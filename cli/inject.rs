use super::*;
use bw_agent_core::Redactor;
use items::{arr, field_value};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
};
#[derive(Args)]
pub struct Target {
    #[arg(long)]
    item: String,
    #[arg(long)]
    totp: bool,
    #[arg(long)]
    field: Vec<String>,
    #[arg(last=true,required=true,num_args=1..)]
    command: Vec<String>,
}
fn render(s: &str, item: &V, otp: Option<&str>) -> Result<String> {
    let re = regex::Regex::new(r"\{\{([a-zA-Z0-9_]+)(?::([^}]+))?\}\}")?;
    let mut out = String::new();
    let mut end = 0;
    for cap in re.captures_iter(s) {
        let whole = cap.get(0).unwrap();
        out.push_str(&s[end..whole.start()]);
        end = whole.end();
        let k = &cap[1];
        let key = k
            .strip_suffix("_json")
            .or_else(|| k.strip_suffix("_jsstr"))
            .unwrap_or(k);
        let val = match key {
            "item_id" => item["id"].as_str().context("Missing ID")?,
            "username" => item["login"]["username"].as_str().unwrap_or(""),
            "notes" => item["notes"].as_str().unwrap_or(""),
            "password" => item["login"]["password"]
                .as_str()
                .filter(|s| !s.is_empty())
                .context("Missing password")?,
            "totp" => otp.context("Missing TOTP")?,
            "field" => field_value(item, cap.get(2).context("Missing field name")?.as_str())?,
            _ => bail!("Unknown placeholder"),
        };
        if k.ends_with("_json") {
            out.push_str(&json!(val).to_string())
        } else if k.ends_with("_jsstr") {
            let encoded = json!(json!(val).to_string()).to_string();
            out.push_str(&encoded[1..encoded.len() - 1])
        } else {
            out.push_str(val)
        }
    }
    out.push_str(&s[end..]);
    Ok(out)
}
fn stream(mut input: impl Read, mut output: impl Write, mut redactor: Redactor) -> Result<()> {
    let mut buf = [0; 8192];
    let mut pending = Vec::new();
    loop {
        let n = input.read(&mut buf)?;
        pending.extend_from_slice(&buf[..n]);
        let len = match std::str::from_utf8(&pending) {
            Ok(_) => pending.len(),
            Err(e) if e.error_len().is_none() && n > 0 => e.valid_up_to(),
            Err(_) => bail!("Child output must be UTF-8"),
        };
        let chunk = String::from_utf8(pending.drain(..len).collect())?;
        output.write_all(redactor.write(chunk, n == 0).as_bytes())?;
        output.flush()?;
        if n == 0 {
            return Ok(());
        }
    }
}
pub fn run(v: &Vault, t: Target, pipe: bool) -> Result<u8> {
    let item = v.item(&t.item)?;
    let l = &item["login"];
    let mut template = String::new();
    if pipe {
        io::stdin().read_to_string(&mut template)?;
    }
    let needs = if pipe {
        regex::Regex::new(r"\{\{totp(_json|_jsstr)?\}\}")?.is_match(&template)
    } else {
        t.totp || l["totp"].as_str().is_some_and(|s| !s.is_empty())
    };
    let code = if needs {
        let res = v.request("GET", &format!("/object/totp/{}", t.item), None)?;
        Some(
            res.as_str()
                .or_else(|| res["data"].as_str())
                .filter(|s| !s.is_empty())
                .context("Missing TOTP")?
                .to_owned(),
        )
    } else {
        None
    };
    let mut cmd = Command::new(&t.command[0]);
    cmd.args(&t.command[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in ["BW_SESSION", "BW_CLIENTSECRET", "BW_AGENT_MASTER"] {
        cmd.env_remove(k);
    }
    for prefix in ["BW_AGENT", "VW"] {
        for (key, value) in [
            ("ITEM_ID", Some(t.item.as_str())),
            ("USERNAME", l["username"].as_str()),
            ("PASSWORD", l["password"].as_str()),
            ("TOTP", code.as_deref()),
            ("NOTES", item["notes"].as_str()),
        ] {
            let name = format!("{prefix}_{key}");
            cmd.env_remove(&name);
            if !pipe && let Some(val) = value {
                cmd.env(name, val);
            }
        }
    }
    let data = if pipe {
        cmd.stdin(Stdio::piped());
        Some(render(&template, &item, code.as_deref())?)
    } else {
        for pair in &t.field {
            let (key, name) = pair.split_once('=').context("Expected FieldName=ENV_VAR")?;
            ensure!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "Invalid environment variable"
            );
            cmd.env(name, field_value(&item, key)?);
        }
        None
    };
    let mut secrets = vec![];
    for val in [&l["password"], &l["totp"], &item["notes"]]
        .into_iter()
        .chain(arr(&item["fields"]).iter().map(|x| &x["value"]))
        .chain(arr(&l["fido2Credentials"]).iter().map(|x| &x["keyValue"]))
        .filter_map(V::as_str)
        .chain(code.as_deref())
        .filter(|s| !s.is_empty())
    {
        let encoded = json!(val).to_string();
        let double = json!(encoded).to_string();
        secrets.extend([
            val.to_owned(),
            encoded[1..encoded.len() - 1].into(),
            double[1..double.len() - 1].into(),
        ]);
    }
    let out = Redactor::new(secrets.clone())?;
    let err = Redactor::new(secrets)?;
    let mut child = cmd.spawn().context("Cannot start target command")?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let a = thread::spawn(move || stream(stdout, io::stdout(), out));
    let b = thread::spawn(move || stream(stderr, io::stderr(), err));
    let write = data
        .map(|s| child.stdin.take().unwrap().write_all(s.as_bytes()))
        .transpose();
    let status = child.wait()?;
    for handle in [a, b] {
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("Redaction failed"))??;
    }
    write?;
    Ok(status.code().unwrap_or(1) as u8)
}
