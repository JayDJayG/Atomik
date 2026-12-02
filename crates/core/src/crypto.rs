use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{Error, Result};

type Hmac256 = Hmac<Sha256>;

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

pub fn generate_key() -> Result<String> {
    Ok(hex::encode(random::<32>()?))
}

pub(crate) fn new_id(prefix: &str) -> Result<String> {
    Ok(format!(
        "{prefix}_{}",
        URL_SAFE_NO_PAD.encode(random::<15>()?)
    ))
}

#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_hex(s: &str) -> Result<Self> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(s, &mut bytes)
            .map_err(|_| Error::Invalid("INBOX_MASTER_KEY must contain exactly 64 hex digits"))?;
        Ok(Self(bytes))
    }

    fn derive(&self, domain: &[u8], id: &str) -> [u8; 32] {
        let mut mac = Hmac256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(domain);
        mac.update(id.as_bytes());
        mac.finalize().into_bytes().into()
    }

    pub(crate) fn signing_secret(&self, id: &str) -> String {
        format!(
            "whsec_{}",
            hex::encode(self.derive(b"atomik/webhook/v1\0", id))
        )
    }

    pub(crate) fn registry_tag(&self) -> [u8; 32] {
        self.derive(b"atomik/key-check/v1\0", "")
    }
}

pub(crate) fn verify(secret: &str, header: Option<&str>, body: &[u8]) -> bool {
    verify_hex(secret, header.and_then(|v| v.strip_prefix("sha256=")), body)
}

pub(crate) fn verify_hex(secret: &str, hex_mac: Option<&str>, body: &[u8]) -> bool {
    let Some(hex_mac) = hex_mac else {
        return false;
    };
    let mut expected = [0; 32];
    if hex::decode_to_slice(hex_mac, &mut expected).is_err() {
        return false;
    }
    let mut mac = Hmac256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}
