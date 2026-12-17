use super::*;
use bw_agent_core::keychain::{keychain_read, keychain_write};
use std::{
    env, fs,
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;
fn keychain_name(prefix: &str, server: &str, key: &str) -> String {
    // Encode the tuple unambiguously, including for custom prefixes and URL paths.
    json!([prefix, server.trim_end_matches('/'), key]).to_string()
}
fn read(p: &Profile, key: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(keychain_read(
        keychain_name(&p.keychain_service, &p.server_url, key),
        p.email.clone(),
    )?))
}
pub fn store(p: &Profile, tty: bool, password_only: bool) -> Result<V> {
    ensure!(
        !p.email.is_empty() && !p.server_url.is_empty(),
        "Run init first"
    );
    let mut entries = vec![];
    for (key, label) in [
        ("client_id", "API client ID"),
        ("client_secret", "API client secret"),
        ("master_password", "Master password"),
    ] {
        if password_only && key != "master_password" {
            continue;
        }
        let prompt = format!("{} ({} at {})", label, p.email, p.server_url);
        let value = if tty {
            rpassword::prompt_password(format!("{prompt}: "))?
        } else {
            let result=Command::new("/usr/bin/osascript").args(["-e","on run argv\nreturn text returned of (display dialog (item 1 of argv) with title \"bw-agent\" default answer \"\" with hidden answer)\nend run",&prompt]).output()?;
            ensure!(result.status.success(), "Keychain setup cancelled");
            String::from_utf8(result.stdout)?
                .trim_end_matches(['\r', '\n'])
                .to_owned()
        };
        ensure!(!value.is_empty(), "Empty Keychain value");
        entries.push((key, value));
    }
    let mut stored = vec![];
    for (key, value) in entries {
        keychain_write(
            keychain_name(&p.keychain_service, &p.server_url, key),
            p.email.clone(),
            value,
        )?;
        stored.push(key);
    }
    Ok(json!({"ok":true,"account":p.email,"profile":p.name,"stored":stored}))
}
fn plist_path(p: &Profile) -> Result<PathBuf> {
    Ok(env::home_dir()
        .context("Missing home")?
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", p.launchd_label)))
}
fn domain() -> Result<String> {
    let out = Command::new("/usr/bin/id").arg("-u").output()?;
    ensure!(out.status.success(), "Unable to determine user");
    Ok(format!("gui/{}", std::str::from_utf8(&out.stdout)?.trim()))
}
fn launch_code(args: &[&str]) -> Result<i32> {
    Command::new("/bin/launchctl")
        .args(args)
        .output()?
        .status
        .code()
        .context("launchctl was interrupted")
}
fn launch(args: &[&str]) -> Result<bool> {
    Ok(launch_code(args)? == 0)
}
fn registered(code: i32) -> Result<bool> {
    match code {
        0 => Ok(true),
        113 => Ok(false), // launchctl error 113: Could not find specified service
        _ => bail!("Cannot determine LaunchAgent state (launchctl print exited {code})"),
    }
}
fn unload(target: &str, mut run: impl FnMut(&[&str]) -> Result<i32>) -> Result<()> {
    let code = run(&["bootout", target])?;
    // bootout may return before removal completes. Keep the plist on uncertainty.
    for _ in 0..40 {
        if !registered(run(&["print", target])?)? {
            return Ok(());
        }
        ensure!(
            code == 0,
            "LaunchAgent still registered (bootout exited {code})"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    bail!("Timed out waiting for LaunchAgent removal")
}
fn owned(p: &Profile) -> Result<bool> {
    let path = plist_path(p)?;
    if !path.try_exists()? {
        return Ok(false);
    }
    let doc = plist::Value::from_file(path)?;
    let Some(d) = doc.as_dictionary() else {
        return Ok(false);
    };
    let args = d.get("ProgramArguments").and_then(|a| a.as_array());
    Ok(
        d.get("Label").and_then(|x| x.as_string()) == Some(&p.launchd_label)
            && args.is_some_and(|args| {
                args.ends_with(&[
                    plist::Value::from("serve"),
                    plist::Value::from("--profile"),
                    plist::Value::from(p.name.clone()),
                ])
            }),
    )
}
pub fn restart(p: &Profile, force: bool) -> bool {
    let attempt = || -> Result<bool> {
        if !owned(p)? {
            return Ok(false);
        }
        let target = format!("{}/{}", domain()?, p.launchd_label);
        if force {
            launch(&["kickstart", "-k", &target])
        } else {
            launch(&["kickstart", &target])
        }
    };
    attempt().unwrap_or(false)
}
pub fn manage(p: &Profile, op: Operation) -> Result<V> {
    let file = plist_path(p)?;
    if matches!(op, Operation::Status) {
        return Ok(status(p, Some(&file)));
    }
    let dom = domain()?;
    let target = format!("{dom}/{}", p.launchd_label);
    if file.try_exists()? {
        ensure!(owned(p)?, "Refusing to replace an unrelated LaunchAgent");
        unload(&target, launch_code)?;
    } else {
        ensure!(
            !registered(launch_code(&["print", &target])?)?,
            "LaunchAgent label already in use"
        )
    }
    if matches!(op, Operation::Uninstall) {
        if file.try_exists()? {
            fs::remove_file(&file)?
        }
        return Ok(json!({"removed":file,"label":p.launchd_label}));
    }
    let logs = env::home_dir()
        .context("Missing home")?
        .join("Library/Logs/bw-agent")
        .join(&p.name);
    fs::create_dir_all(&logs)?;
    fs::create_dir_all(file.parent().unwrap())?;
    let mut vars = json!({"PATH":env::var("PATH")?,"BW_AGENT_PROFILE":p.name});
    for key in ["BW_AGENT_HOME", "XDG_CONFIG_HOME"] {
        if let Ok(x) = env::var(key) {
            vars[key] = json!(std::path::absolute(x)?)
        }
    }
    let doc = json!({
        "Label": p.launchd_label,
        "ProgramArguments": [env::current_exe()?, "serve", "--profile", p.name],
        "EnvironmentVariables": vars,
        "RunAtLoad": true, "KeepAlive": true, "ThrottleInterval": 10,
        "StandardOutPath": logs.join("stdout.log"),
        "StandardErrorPath": logs.join("stderr.log"),
    });
    plist::to_file_xml(&file, &doc)?;
    ensure!(
        launch(&[
            "bootstrap",
            &dom,
            file.to_str().context("Invalid plist path")?
        ])?,
        "LaunchAgent bootstrap failed"
    );
    Ok(json!({"plistPath":file,"label":p.launchd_label,"logDir":logs}))
}
fn bw(p: &Profile) -> Command {
    let mut c = Command::new("bw");
    for key in [
        "BW_SESSION",
        "BW_CLIENTID",
        "BW_CLIENTSECRET",
        "BW_AGENT_MASTER",
    ] {
        c.env_remove(key);
    }
    if let Some(dir) = &p.bw_data_dir {
        c.env("BITWARDENCLI_APPDATA_DIR", dir);
    }
    c.stdin(Stdio::null());
    c
}
fn checked(cmd: &mut Command) -> Result<Vec<u8>> {
    let out = cmd
        .arg("--nointeraction")
        .output()
        .context("Cannot execute bw")?;
    ensure!(
        out.status.success(),
        "Bitwarden command failed ({})",
        out.status
    );
    Ok(out.stdout)
}
fn unlock(mut command: Command, master: &str) -> Result<Zeroizing<String>> {
    let bytes = checked(
        command
            .args(["unlock", "--passwordenv", "BW_AGENT_MASTER", "--raw"])
            .env("BW_AGENT_MASTER", master),
    )?;
    let mut session = Zeroizing::new(String::from_utf8(bytes)?);
    let n = session.trim_end().len();
    session.truncate(n);
    ensure!(
        !session.is_empty() && !session.contains(char::is_whitespace),
        "Invalid session"
    );
    Ok(session)
}
pub fn serve(p: &Profile) -> Result<u8> {
    ensure!(
        !p.email.is_empty() && !p.server_url.is_empty(),
        "Run init first"
    );
    if let Some(dir) = &p.bw_data_dir {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?
    }
    let mut status: V = serde_json::from_slice(&checked(bw(p).arg("status"))?)?;
    if status["status"] == "unauthenticated" {
        checked(bw(p).args(["config", "server", &p.server_url]))?;
        checked(
            bw(p)
                .args(["login", "--apikey"])
                .env("BW_CLIENTID", read(p, "client_id")?.as_str())
                .env("BW_CLIENTSECRET", read(p, "client_secret")?.as_str()),
        )?;
        status = serde_json::from_slice(&checked(bw(p).arg("status"))?)?;
    }
    ensure!(
        status["status"] == "locked" || status["status"] == "unlocked",
        "Unknown bw status"
    );
    ensure!(
        status["userEmail"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(&p.email)),
        "Vault account differs from profile"
    );
    p.check_server(&status)?;
    let session = unlock(bw(p), &read(p, "master_password")?)?;
    if checked(bw(p).arg("sync").env("BW_SESSION", session.as_str())).is_err() {
        eprintln!("Initial sync failed")
    }
    Err(server(bw(p), p.port, &session).exec().into())
}

fn server(mut cmd: Command, port: u16, session: &str) -> Command {
    cmd.args([
        "serve",
        "--hostname",
        "127.0.0.1",
        "--port",
        &port.to_string(),
    ])
    .env("BW_SESSION", session);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_confirmed_removal_even_after_bootout_success() {
        for (bootout, state, ok) in [
            (0, 113, true),
            (1, 113, true),
            (1, 0, false),
            (0, 1, false),
            (1, 1, false),
        ] {
            let mut calls = vec![];
            let result = unload("fixture", |args| {
                assert_eq!(args[1], "fixture");
                calls.push(args[0].to_string());
                Ok(if args[0] == "bootout" { bootout } else { state })
            });
            assert_eq!(result.is_ok(), ok);
            assert_eq!(calls, ["bootout", "print"]);
        }
        let mut pending = [0, 0, 113].into_iter();
        unload("fixture", |_| Ok(pending.next().unwrap())).unwrap();
        assert!(pending.next().is_none());
    }
    #[test]
    fn keychain_is_scoped_to_the_effective_server() {
        for key in ["client_id", "client_secret", "master_password"] {
            let a = keychain_name("work", "https://a.example", key);
            assert_eq!(a, keychain_name("work", "https://a.example/", key));
            assert_ne!(a, keychain_name("work", "https://b.example", key));
            assert_ne!(a, keychain_name("work", "https://a.example/other", key));
        }
    }
    #[test]
    fn master_only_reaches_unlock() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir()?;
        let fake = tmp.path().join("bw");
        fs::write(
            &fake,
            r#"#!/bin/sh
set -eu
case "$1" in
unlock)
    test "$*" = "unlock --passwordenv BW_AGENT_MASTER --raw --nointeraction"
    test "$BW_AGENT_MASTER" = "fixture-only"
    echo test-session
    ;;
serve)
    test "$*" = "serve --hostname 127.0.0.1 --port 19001"
    test -z "${BW_AGENT_MASTER+x}"
    test "$BW_SESSION" = "test-session"
    ;;
*) exit 2 ;;
esac
"#,
        )?;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700))?;
        let session = unlock(Command::new(&fake), "fixture-only")?;
        let mut cmd = server(Command::new(&fake), 19001, &session);
        assert!(cmd.status()?.success());
        Ok(())
    }
}
