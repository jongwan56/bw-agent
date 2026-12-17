use super::*;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Init {
    #[arg(long)]
    server: String,
    #[arg(long)]
    email: String,
    #[arg(long)]
    name: Option<String>,
    #[arg(long,value_parser=clap::value_parser!(u16).range(1024..))]
    port: Option<u16>,
    #[arg(long)]
    default: bool,
    #[arg(long)]
    install_daemon: bool,
    #[arg(long)]
    keychain_service: Option<String>,
    #[arg(long)]
    launchd_label: Option<String>,
    #[arg(long)]
    bw_data_dir: Option<PathBuf>,
    #[arg(long, conflicts_with = "bw_data_dir")]
    shared_bw_data: bool,
    #[arg(long)]
    profile_item_id: Option<String>,
    #[arg(long)]
    sensitive_item_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    #[serde(skip)]
    pub name: String,
    #[serde(alias = "server_url")]
    pub server_url: String,
    #[serde(alias = "account_email")]
    pub email: String,
    pub port: u16,
    #[serde(alias = "keychain_service")]
    pub keychain_service: String,
    #[serde(alias = "launchd_label")]
    pub launchd_label: String,
    #[serde(alias = "bw_data_dir")]
    pub bw_data_dir: Option<PathBuf>,
    #[serde(alias = "profile_item_id")]
    pub profile_item_id: Option<String>,
    #[serde(alias = "sensitive_item_id")]
    pub sensitive_item_id: Option<String>,
}
fn validate_server(value: &str) -> Result<()> {
    let url = url::Url::parse(value).context("Invalid vault server URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "Expected an HTTP(S) server URL without credentials, query or fragment"
    );
    Ok(())
}
impl Profile {
    pub fn check_server(&self, status: &V) -> Result<()> {
        if status["serverUrl"].is_null() && self.server_url.is_empty() {
            return Ok(());
        }
        let actual = status["serverUrl"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("Cannot verify vault server. Configure bw with an explicit server URL")?;
        validate_server(actual)?;
        ensure!(
            self.server_url.is_empty()
                || actual.trim_end_matches('/') == self.server_url.trim_end_matches('/'),
            "Vault server differs from the selected profile"
        );
        Ok(())
    }
}
enum Load {
    Init,
    List,
    Named,
    Environment,
}
pub struct Config {
    root: PathBuf,
    settings: V,
}
fn var(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| env::var(n).ok().filter(|x| !x.is_empty()))
}
fn read(path: &Path) -> Result<V> {
    if !path.try_exists()? {
        return Ok(json!({}));
    }
    let obj: V =
        serde_json::from_slice(&fs::read(path)?).context("Invalid profile configuration")?;
    ensure!(obj.is_object(), "Expected a configuration object");
    Ok(obj)
}
fn write(path: &Path, v: &V) -> Result<()> {
    let dir = path.parent().context("Missing config directory")?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    writeln!(tmp, "{}", serde_json::to_string_pretty(v)?)?;
    tmp.persist(path)?;
    Ok(())
}
pub fn valid(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x))
}
impl Config {
    pub fn load() -> Result<Self> {
        let root = if let Some(p) = var(&["BW_AGENT_HOME"]) {
            std::path::absolute(p)?
        } else {
            var(&["XDG_CONFIG_HOME"])
                .map(PathBuf::from)
                .or_else(|| std::env::home_dir().map(|p| p.join(".config")))
                .context("No config directory")?
                .join("bw-agent")
        };
        Ok(Self {
            settings: read(&root.join("config.json"))?,
            root,
        })
    }
    fn path(&self, name: &str) -> PathBuf {
        self.root.join("profiles").join(format!("{name}.json"))
    }
    fn names(&self) -> Result<Vec<String>> {
        let mut names = vec![];
        let dir = self.root.join("profiles");
        if dir.try_exists()? {
            for f in fs::read_dir(dir)? {
                if let Some(n) = f?
                    .file_name()
                    .to_str()
                    .and_then(|x| x.strip_suffix(".json"))
                {
                    names.push(n.to_owned())
                }
            }
        }
        names.sort();
        Ok(names)
    }
    fn get(&self, name: String, mode: Load) -> Result<Profile> {
        ensure!(valid(&name), "Invalid profile name");
        if matches!(mode, Load::Init | Load::Named) {
            ensure!(
                !self
                    .names()?
                    .iter()
                    .any(|n| n != &name && n.eq_ignore_ascii_case(&name)),
                "Profile name differs only in case from an existing profile"
            );
        }
        let overrides = matches!(mode, Load::Named | Load::Environment);
        let path = self.path(&name);
        let required = |file: &Path| -> Result<V> {
            let bytes = fs::read(file).context("Profile unavailable. Run init first")?;
            serde_json::from_slice(&bytes).context("Invalid profile configuration")
        };
        let mut raw = match mode {
            Load::Init => read(&path)?,
            Load::List | Load::Named => required(&path)?,
            Load::Environment => match var(&["BW_AGENT_CONFIG_FILE", "VW_CONFIG_FILE"]) {
                Some(file) => required(Path::new(&file))?,
                None if var(&["BW_AGENT_PORT", "VW_PORT"]).is_some() => json!({}),
                None => bail!("Profile unavailable. Run init first"),
            },
        };
        let prefix = format!("io.github.bw-agent.{name}");
        let map = raw.as_object_mut().context("Invalid profile record")?;
        for (k, old, default, vars) in [
            (
                "serverUrl",
                "server_url",
                json!(""),
                ["BW_AGENT_SERVER_URL", "VW_SERVER_URL"],
            ),
            (
                "email",
                "account_email",
                json!(""),
                ["BW_AGENT_EMAIL", "VW_EMAIL"],
            ),
            (
                "keychainService",
                "keychain_service",
                json!(prefix),
                ["BW_AGENT_KEYCHAIN_PREFIX", "VW_KEYCHAIN_PREFIX"],
            ),
            (
                "launchdLabel",
                "launchd_label",
                json!(format!("{prefix}.serve")),
                ["BW_AGENT_LAUNCHD_LABEL", "VW_LAUNCHD_LABEL"],
            ),
            (
                "bwDataDir",
                "bw_data_dir",
                json!(self.root.join("bw-data").join(&name)),
                ["BW_AGENT_BW_DATA_DIR", "BITWARDENCLI_APPDATA_DIR"],
            ),
        ] {
            let legacy = map.remove(old);
            map.entry(k).or_insert_with(|| legacy.unwrap_or(default));
            if overrides && let Some(x) = var(&vars) {
                map.insert(k.into(), json!(x));
            }
        }
        map.entry("port").or_insert(json!(18087));
        if overrides && let Some(port) = var(&["BW_AGENT_PORT", "VW_PORT"]) {
            map.insert("port".into(), json!(port.parse::<u16>()?));
        }
        let mut p: Profile = serde_json::from_value(raw).context("Invalid profile record")?;
        if !p.server_url.is_empty() {
            validate_server(&p.server_url)?;
        }
        p.name = name;
        ensure!(p.port >= 1024, "Invalid port");
        ensure!(
            !p.launchd_label.is_empty()
                && p.launchd_label
                    .bytes()
                    .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x)),
            "Invalid LaunchAgent label"
        );
        Ok(p)
    }
    pub fn resolve(&self, explicit: Option<String>) -> Result<Profile> {
        if let Some(name) = explicit {
            return self.get(name, Load::Named);
        }
        if let Some(default) = self.settings.get("defaultProfile") {
            let name = default.as_str().context("Invalid default profile")?;
            return self.get(name.into(), Load::Named);
        }
        let names = self.names()?;
        match names.iter().find(|n| *n == "default").or(names.first()) {
            Some(name) => self.get(name.clone(), Load::Named),
            None => self.get("default".into(), Load::Environment),
        }
    }
    fn summary(&self, p: &Profile) -> V {
        json!({"name":p.name,"default":self.settings["defaultProfile"]==p.name,"email":p.email,"serverUrl":p.server_url,"port":p.port,"keychainService":p.keychain_service,"launchdLabel":p.launchd_label,"bwDataDir":p.bw_data_dir,"configPath":self.path(&p.name)})
    }
    pub fn list(&self) -> Result<V> {
        Ok(V::Array(
            self.names()?
                .into_iter()
                .map(|n| Ok(self.summary(&self.get(n, Load::List)?)))
                .collect::<Result<_>>()?,
        ))
    }
    pub fn init(mut self, name: Option<String>, opts: Init) -> Result<V> {
        let name = name.or(opts.name).unwrap_or_else(|| "default".into());
        let mut p = self.get(name.clone(), Load::Init)?;
        let path = self.path(&name);
        validate_server(&opts.server)?;
        ensure!(!opts.email.is_empty(), "Missing email");
        p.server_url = opts.server.trim_end_matches('/').into();
        p.email = opts.email;
        if let Some(port) = opts.port {
            p.port = port
        } else if !path.try_exists()? {
            let profiles = self.list()?;
            while profiles
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["port"] == p.port)
            {
                p.port = p.port.checked_add(1).context("No free port")?;
            }
        }
        if let Some(service) = opts.keychain_service {
            p.keychain_service = service
        }
        if let Some(label) = opts.launchd_label {
            ensure!(
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|x| x.is_ascii_alphanumeric() || b"._-".contains(&x)),
                "Invalid LaunchAgent label"
            );
            p.launchd_label = label
        }
        if opts.shared_bw_data {
            p.bw_data_dir = None
        } else if opts.bw_data_dir.is_some() {
            p.bw_data_dir = opts.bw_data_dir
        }
        p.profile_item_id = opts.profile_item_id.or(p.profile_item_id);
        p.sensitive_item_id = opts.sensitive_item_id.or(p.sensitive_item_id);
        write(&path, &serde_json::to_value(&p)?)?;
        if opts.default || self.settings["defaultProfile"].is_null() {
            self.settings["defaultProfile"] = json!(name);
            write(&self.root.join("config.json"), &self.settings)?;
        }
        let mut out = self.summary(&p);
        let m = out.as_object_mut().unwrap();
        m.remove("name");
        let default = m.remove("default").unwrap();
        m.insert("isDefault".into(), default);
        out["profile"] = json!(name);
        out["ok"] = json!(true);
        let mut steps = vec![format!("bw-agent keychain-set --profile {name} --tty")];
        if opts.install_daemon {
            out["daemon"] = service::manage(&p, service::Operation::Install)?
        } else {
            steps.push(format!("bw-agent daemon install --profile {name}"))
        }
        steps.push(format!("bw-agent status --profile {name}"));
        out["nextSteps"] = json!(steps);
        Ok(out)
    }
}
