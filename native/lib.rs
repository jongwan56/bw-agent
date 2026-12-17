use anyhow::{Result, anyhow};
use rand::{Rng, seq::SliceRandom};

pub fn base_domain(host: String) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return host;
    }
    psl::domain_str(&host).unwrap_or(&host).to_owned()
}

pub fn generate_password(length: f64, special: bool) -> Result<String> {
    if !(12.0..=128.0).contains(&length) || length.fract() != 0.0 {
        return Err(anyhow!("Password length must be an integer from 12 to 128",));
    }
    let mut classes: Vec<&[u8]> = vec![
        b"abcdefghijklmnopqrstuvwxyz",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        b"0123456789",
    ];
    if special {
        classes.push(b"!@#$%^&*()-_=+[]{}");
    }
    let alphabet = classes.concat();
    let mut rng = rand::rng();
    let mut bytes = Vec::with_capacity(length as usize);
    for class in classes {
        bytes.push(class[rng.random_range(0..class.len())]);
    }
    while bytes.len() < length as usize {
        bytes.push(alphabet[rng.random_range(0..alphabet.len())]);
    }
    bytes.shuffle(&mut rng);
    Ok(String::from_utf8(bytes).expect("password alphabet is ASCII"))
}

#[cfg(target_os = "macos")]
pub mod keychain {
    use super::*;
    use security_framework::passwords::{PasswordOptions, generic_password, set_generic_password};
    use zeroize::Zeroizing;

    pub fn keychain_write(service: String, account: String, value: String) -> Result<()> {
        let value = Zeroizing::new(value);
        set_generic_password(&service, &account, value.as_bytes())
            .map_err(|e| anyhow!(format!("Keychain write failed ({})", e.code())))
    }

    pub fn keychain_read(service: String, account: String) -> Result<String> {
        let options = PasswordOptions::new_generic_password(&service, &account);
        let bytes = generic_password(options)
            .map_err(|e| anyhow!(format!("Keychain read failed ({})", e.code())))?;
        String::from_utf8(bytes).map_err(|_| anyhow!("Invalid UTF-8 in Keychain"))
    }
}

/// Keep unmodified input until every possible match at its start is known.
/// Overlapping matches must stay covered even when one ends in a later write.
pub struct Redactor {
    matcher: aho_corasick::AhoCorasick,
    pending: String,
    covered: usize,
}

impl Redactor {
    pub fn new(values: Vec<String>) -> Result<Self> {
        let matcher = aho_corasick::AhoCorasick::new(values.into_iter().filter(|s| !s.is_empty()))
            .map_err(|_| anyhow!("Failed to initialize redaction"))?;
        Ok(Self {
            matcher,
            pending: String::new(),
            covered: 0,
        })
    }

    pub fn write(&mut self, chunk: String, finish: bool) -> String {
        self.pending.push_str(&chunk);
        let keep = if finish {
            0
        } else {
            self.matcher.max_pattern_len().saturating_sub(1)
        };
        let limit = self
            .pending
            .floor_char_boundary(self.pending.len().saturating_sub(keep));
        if limit == 0 {
            return String::new();
        }
        let mut output = String::new();
        let mut cursor = self.covered;
        let mut ends = vec![0; limit];
        for m in self.matcher.find_overlapping_iter(&self.pending) {
            if m.start() < limit {
                ends[m.start()] = ends[m.start()].max(m.end());
            }
        }
        for (start, end) in ends.into_iter().enumerate() {
            if end <= cursor {
                continue;
            }
            if start >= cursor {
                output.push_str(&self.pending[cursor..start]);
                output.push_str("[REDACTED]");
            }
            cursor = end;
        }
        if cursor < limit {
            output.push_str(&self.pending[cursor..limit]);
        }
        self.covered = cursor.saturating_sub(limit);
        self.pending.drain(..limit);
        output
    }
}
