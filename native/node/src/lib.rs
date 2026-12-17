use bw_agent_core as core;
use napi::{Error, Result};
use napi_derive::napi;

#[napi]
pub fn base_domain(host: String) -> String {
    core::base_domain(host)
}
#[napi]
pub fn generate_password(length: f64, special: bool) -> Result<String> {
    core::generate_password(length, special).map_err(|e| Error::from_reason(e.to_string()))
}
#[napi]
pub struct Redactor(core::Redactor);
#[napi]
impl Redactor {
    #[napi(constructor)]
    pub fn new(values: Vec<String>) -> Result<Self> {
        core::Redactor::new(values)
            .map(Self)
            .map_err(|e| Error::from_reason(e.to_string()))
    }
    #[napi]
    pub fn write(&mut self, chunk: String, finish: bool) -> String {
        self.0.write(chunk, finish)
    }
}

pub mod approval;

#[napi]
pub fn valid_relying_party(host: String) -> bool {
    host == "localhost" || psl::domain_str(&host).is_some()
}
