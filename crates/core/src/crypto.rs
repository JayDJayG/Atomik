use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::{Error, Result};

type Hmac256 = Hmac<Sha256>;

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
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

    pub(crate) fn mac(&self, domain: &[u8]) -> Hmac256 {
        let mut mac = Hmac256::new_from_slice(&self.0).expect("HMAC accepts any key length");
        mac.update(domain);
        mac
    }

    fn derive(&self, domain: &[u8], id: &str) -> [u8; 32] {
        let mut mac = self.mac(domain);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_registries_and_listener_secrets_remain_readable_across_upgrades() {
        let master = MasterKey::from_hex(&"00".repeat(32)).unwrap();
        // Independent HMAC-SHA256 vectors for the v1 domain labels and a 32-byte zero key.
        assert_eq!(
            hex::encode(master.registry_tag()),
            "f07c6f68b93aace00c1beec52cdf3606513f46cde8a0678082f14f869153bd3b"
        );
        let example_secret = master.signing_secret("lsn_example");
        // Check the prefix separately so the test vector doesn't look like a Stripe credential.
        assert_eq!(
            example_secret.strip_prefix("whsec_"),
            Some("7d625c62de919e416e215806b8e85b1aff0283edd00c217d15ae8ebbe41b8818")
        );
        assert_ne!(master.signing_secret("lsn_other"), example_secret);
    }

    #[test]
    fn verifies_the_exact_bytes_in_the_configured_signature_format() {
        // RFC 4231, test case 2.
        let body = b"what do ya want for nothing?";
        let digest = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        let prefixed = format!("sha256={digest}");
        assert!(verify_hex("Jefe", Some(digest), body));
        assert!(verify("Jefe", Some(&prefixed), body));
        assert!(!verify("Jefe", Some(digest), body));
        assert!(!verify_hex("Jefe", Some(&prefixed), body));
        assert!(!verify(
            "Jefe",
            Some(&prefixed),
            b"what do ya want for nothing?\n"
        ));
        for invalid in [
            None,
            Some("sha256="),
            Some("sha256=not-hex"),
            Some(&prefixed[..69]),
        ] {
            assert!(!verify("Jefe", invalid, body));
        }
    }
}
