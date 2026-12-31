use crate::config::{AuthMode, DEFAULT_REALITY_DECOY, parse_and_validate_reality_decoy};
use crate::crypto::{
    decode_reality_private_key, fill_random, hmac_sha256, validate_reality_short_id,
};
use crate::state::PersistedSettings;
use crate::vless::uuid_str_to_bytes;
use std::collections::HashMap;
use std::sync::Arc;
use zeroize::Zeroizing;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtprotoSecretMode {
    FakeTls,
    Obfuscated2,
}
impl MtprotoSecretMode {
    pub fn parse(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("dd") {
            Self::Obfuscated2
        } else {
            Self::FakeTls
        }
    }
}
redact_debug!(HotConfig);
#[derive(Clone)]
pub struct HotConfig {
    pub auth_mode: AuthMode,
    pub http_proxy_enabled: bool,
    pub socks_enabled: bool,
    pub mtproto_enabled: bool,
    pub mtproto_secret_mode: MtprotoSecretMode,
    pub trusttunnel_enabled: bool,
    pub vless_enabled: bool,
    pub strict_chaining: bool,
    pub mtproto_secret: [u8; 16],
    pub mtproto_cloak_domain: Option<String>,
    reality_private_key: Zeroizing<[u8; 32]>,
    pub reality_short_id: [u8; 8],
    pub reality_decoy_host: String,
    pub reality_decoy_port: u16,
    vless_hmac_key: [u8; 32],
    vless_users_by_tag: HashMap<[u8; 32], String>,
}
impl HotConfig {
    pub fn from_settings(
        s: &PersistedSettings,
        existing_hmac_key: Option<[u8; 32]>,
    ) -> Result<Arc<Self>, String> {
        let key = match existing_hmac_key {
            Some(key) => key,
            None => new_lookup_key(fill_random)?,
        };
        Ok(Self::with_key(s, key))
    }

    pub(crate) fn with_key(s: &PersistedSettings, hmac_key: [u8; 32]) -> Arc<Self> {
        let mut mtproto_secret = [0x55u8; 16];
        if let Ok(decoded) = hex::decode(s.mtproto_secret_hex.trim())
            && decoded.len() >= 16
        {
            mtproto_secret.copy_from_slice(&decoded[..16]);
        }

        let mtproto_secret_mode = MtprotoSecretMode::parse(&s.mtproto_secret_mode);

        let mtproto_cloak_domain = if s.mtproto_enabled
            && s.mtproto_cloak_fallback
            && mtproto_secret_mode == MtprotoSecretMode::FakeTls
        {
            let dom = s.mtproto_cloak_domain.trim();
            let collides_tt = s.trusttunnel_enabled
                && !s.trusttunnel_sni.is_empty()
                && dom.eq_ignore_ascii_case(s.trusttunnel_sni.trim());
            let collides_vl = s.vless_enabled;
            if dom.is_empty()
                || dom.eq_ignore_ascii_case("localhost")
                || (!s.host.is_empty() && dom.eq_ignore_ascii_case(s.host.trim()))
                || collides_tt
                || collides_vl
            {
                None
            } else {
                Some(dom.to_string())
            }
        } else {
            None
        };

        let reality_private_key = decode_reality_private_key(&s.reality_private_key)
            .unwrap_or_else(|_| Zeroizing::new([0u8; 32]));
        let reality_short_id = validate_reality_short_id(&s.reality_short_id).unwrap_or([0u8; 8]);
        let (reality_decoy_host, reality_decoy_port) =
            parse_and_validate_reality_decoy(&s.reality_decoy)
                .or_else(|_| parse_and_validate_reality_decoy(DEFAULT_REALITY_DECOY))
                .unwrap_or_else(|_| ("www.microsoft.com".to_string(), 443));

        let mut vless_users_by_tag = HashMap::with_capacity(s.vless_users.len());
        for u in &s.vless_users {
            if let Some(raw_uuid) = uuid_str_to_bytes(&u.id) {
                let tag = hmac_sha256(&hmac_key, &raw_uuid);
                vless_users_by_tag.insert(tag, u.label.clone());
            }
        }

        let strict_chaining =
            !s.outbound_proxy_id.is_empty() && s.outbound_fallback_mode != "fallback_direct";

        Arc::new(Self {
            auth_mode: s.auth_mode,
            http_proxy_enabled: s.http_proxy_enabled,
            socks_enabled: s.socks_enabled,
            mtproto_enabled: s.mtproto_enabled,
            mtproto_secret_mode,
            trusttunnel_enabled: s.trusttunnel_enabled,
            vless_enabled: s.vless_enabled,
            strict_chaining,
            mtproto_secret,
            mtproto_cloak_domain,
            reality_private_key,
            reality_short_id,
            reality_decoy_host,
            reality_decoy_port,
            vless_hmac_key: hmac_key,
            vless_users_by_tag,
        })
    }

    pub fn hmac_key(&self) -> [u8; 32] {
        self.vless_hmac_key
    }

    pub fn reality_private_key(&self) -> &[u8; 32] {
        &self.reality_private_key
    }

    pub fn lookup_vless_user(&self, candidate_uuid: &[u8; 16]) -> Option<&str> {
        let tag = hmac_sha256(&self.vless_hmac_key, candidate_uuid);
        self.vless_users_by_tag.get(&tag).map(String::as_str)
    }
}

fn new_lookup_key(fill: impl FnOnce(&mut [u8]) -> Result<(), String>) -> Result<[u8; 32], String> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill(key.as_mut())?;
    Ok(*key)
}

#[cfg(test)]
mod tests {
    #[test]
    fn failed_random_source_cannot_issue_a_lookup_key() {
        assert!(
            super::new_lookup_key(|data| {
                data[0] = 1;
                Err("Unavailable".into())
            })
            .is_err()
        );
    }
}
