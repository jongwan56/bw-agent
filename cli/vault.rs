use super::*;
use std::time::Duration;
pub struct Vault {
    agent: ureq::Agent,
    base: String,
    pub status: V,
}
impl Vault {
    pub fn local(port: u16) -> Self {
        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self {
            agent,
            base: format!("http://127.0.0.1:{port}"),
            status: V::Null,
        }
    }
    pub fn connect(p: &Profile) -> Result<Self> {
        let mut v = Self::local(p.port);
        let mut st = v.probe();
        let locked = st.as_ref().is_ok_and(|s| s["status"] == "locked");
        if (locked || st.is_err()) && service::restart(p, locked) {
            for _ in 0..60 {
                std::thread::sleep(Duration::from_millis(250));
                st = v.probe();
                if st.as_ref().is_ok_and(|s| s["status"] == "unlocked") {
                    break;
                }
            }
        }
        let s = st?;
        ensure!(s["status"] == "unlocked", "Vault unavailable or locked");
        ensure!(
            p.email.is_empty()
                || s["userEmail"]
                    .as_str()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&p.email)),
            "Vault account differs from the selected profile"
        );
        p.check_server(&s)?;
        v.status = json!({"profile":p.name,"status":"unlocked","userEmail":s["userEmail"],"serverUrl":s["serverUrl"],"lastSync":s["lastSync"],"port":p.port});
        Ok(v)
    }
    pub fn probe(&self) -> Result<V> {
        let mut s = self.request("GET", "/status", None)?;
        if s["template"].is_object() {
            Ok(s["template"].take())
        } else {
            Ok(s)
        }
    }
    pub fn request(&self, method: &str, path: &str, body: Option<&V>) -> Result<V> {
        let url = format!("{}{path}", self.base);
        let mut res = match (method, body) {
            ("GET", None) => self.agent.get(&url).call(),
            ("POST", None) => self.agent.post(&url).send_empty(),
            ("POST", Some(b)) => self.agent.post(&url).send_json(b),
            ("PUT", Some(b)) => self.agent.put(&url).send_json(b),
            _ => bail!("Unsupported request"),
        }
        .context("Cannot reach local bw serve")?;
        ensure!(
            res.status().is_success(),
            "{method} request failed ({})",
            res.status().as_u16()
        );
        let mut data: V = res
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_json()
            .context("Invalid bw response")?;
        ensure!(data["success"] == true, "Vault rejected {method} request");
        Ok(data["data"].take())
    }
    pub fn sync(&self) -> Result<()> {
        self.request("POST", "/sync", None)?;
        Ok(())
    }
    pub fn rows(&self, kind: &str) -> Result<Vec<V>> {
        let data = self.request("GET", &format!("/list/object/{kind}"), None)?;
        match data {
            V::Object(mut obj) => match obj.remove("data") {
                Some(V::Array(a)) => Ok(a),
                _ => bail!("Invalid vault list"),
            },
            _ => bail!("Invalid list response"),
        }
    }
    pub fn item(&self, id: &str) -> Result<V> {
        ensure!(
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "Invalid item ID"
        );
        let item = self.request("GET", &format!("/object/item/{id}"), None)?;
        ensure!(item["id"] == id, "Vault returned a different item");
        Ok(item)
    }
}
