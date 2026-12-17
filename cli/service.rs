use super::*;
#[derive(ValueEnum, Clone, Copy)]
pub enum Operation {
    Install,
    Uninstall,
    Status,
}
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "macos")]
pub use mac::*;
#[cfg(not(target_os = "macos"))]
pub fn restart(_: &Profile, _: bool) -> bool {
    false
}
#[cfg(not(target_os = "macos"))]
pub fn store(_: &Profile, _: bool, _: bool) -> Result<V> {
    bail!("Keychain requires macOS")
}
#[cfg(not(target_os = "macos"))]
pub fn serve(_: &Profile) -> Result<u8> {
    bail!("Managed serve requires macOS. Use a separately managed bw serve.")
}
#[cfg(not(target_os = "macos"))]
pub fn manage(p: &Profile, op: Operation) -> Result<V> {
    ensure!(
        matches!(op, Operation::Status),
        "LaunchAgents require macOS"
    );
    Ok(status(p, None))
}
fn status(p: &Profile, path: Option<&std::path::Path>) -> V {
    let st = Vault::local(p.port).probe().ok();
    json!({"profile":p.name,"label":p.launchd_label,"plistPath":path,"plistExists":path.is_some_and(|x|x.exists()),"port":p.port,"reachable":st.is_some(),"vaultStatus":st.map(|s|s["status"].clone())})
}
