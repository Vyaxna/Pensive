use crate::crypto::{constant_time_eq, fill_random, hkdf_sha256};
use base64::Engine;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY};
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const ENCRYPTED_BLOB_PREFIX: &str = "PARSA_ENC_V1:";
const VAULT_HKDF_SALT: &[u8] = b"parsa-vault-aead-salt";
const VAULT_HKDF_INFO: &[u8] = b"parsa-aes-256-gcm-v1";

#[derive(Clone)]
pub struct VaultKey {
    raw: Zeroizing<[u8; 32]>,
}

impl VaultKey {
    pub fn derive_from_passphrase(passphrase: &str) -> Result<Self, String> {
        let trimmed = passphrase.trim();
        if trimmed.len() < 16 {
            return Err("PARSA_MASTER_KEY must be at least 16 characters".to_string());
        }
        let mut raw = Zeroizing::new([0u8; 32]);
        hkdf_sha256(
            VAULT_HKDF_SALT,
            trimmed.as_bytes(),
            VAULT_HKDF_INFO,
            raw.as_mut(),
        )?;
        Ok(Self { raw })
    }

    pub fn seal(&self, purpose: &str, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, self.raw.as_ref())
            .map_err(|_| "Failed to construct AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut nonce_bytes)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = Vec::with_capacity(plaintext.len() + 16);
        in_out.extend_from_slice(plaintext);
        key.seal_in_place_append_tag(nonce, Aad::from(purpose.as_bytes()), &mut in_out)
            .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

        let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&in_out);

        let encoded = base64::engine::general_purpose::STANDARD.encode(combined);
        let mut out = Vec::with_capacity(ENCRYPTED_BLOB_PREFIX.len() + encoded.len());
        out.extend_from_slice(ENCRYPTED_BLOB_PREFIX.as_bytes());
        out.extend_from_slice(encoded.as_bytes());
        Ok(out)
    }

    pub fn open(&self, purpose: &str, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let text = std::str::from_utf8(blob)
            .map_err(|_| "Encrypted file is not valid UTF-8".to_string())?
            .trim();
        let b64 = text
            .strip_prefix(ENCRYPTED_BLOB_PREFIX)
            .ok_or_else(|| "Missing PARSA_ENC_V1 prefix".to_string())?;
        let combined = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| "Malformed base64 in encrypted blob".to_string())?;
        if combined.len() < NONCE_LEN + 16 {
            return Err("Encrypted blob truncated".to_string());
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&combined[..NONCE_LEN]);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let unbound = UnboundKey::new(&AES_256_GCM, self.raw.as_ref())
            .map_err(|_| "Failed to construct AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);

        let mut buf = combined[NONCE_LEN..].to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(purpose.as_bytes()), &mut buf)
            .map_err(|_| "Decryption failed (wrong PARSA_MASTER_KEY or tampered)".to_string())?;
        Ok(Zeroizing::new(plain.to_vec()))
    }
}

pub fn is_encrypted_blob(data: &[u8]) -> bool {
    data.starts_with(ENCRYPTED_BLOB_PREFIX.as_bytes())
}

pub fn protect_for_disk(
    vault: Option<&VaultKey>,
    purpose: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    match vault {
        Some(vk) => vk.seal(purpose, plaintext),
        None => Ok(plaintext.to_vec()),
    }
}

pub fn unprotect_from_disk(
    vault: Option<&VaultKey>,
    purpose: &str,
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if is_encrypted_blob(raw) {
        let vk = vault.ok_or_else(|| {
            format!("File ({purpose}) is encrypted; set PARSA_MASTER_KEY to unlock")
        })?;
        vk.open(purpose, raw)
    } else {
        Ok(Zeroizing::new(raw.to_vec()))
    }
}

pub fn decode_base32(input: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;

    for b in input.bytes() {
        if matches!(b, b' ' | b'-' | b'=' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            _ => return Err("Invalid Base32 character in TOTP secret".to_string()),
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    if out.len() < 10 {
        return Err("TOTP secret must decode to at least 10 bytes (80 bits)".to_string());
    }
    Ok(out)
}

#[derive(Clone)]
pub struct TotpSecret {
    secret: Zeroizing<Vec<u8>>,
}

impl TotpSecret {
    pub fn from_base32(b32: &str) -> Result<Self, String> {
        let secret = decode_base32(b32)?;
        Ok(Self { secret })
    }

    pub fn code_for_step(&self, step: i64) -> String {
        let counter = (step.max(0) as u64).to_be_bytes();
        let key = hmac::Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, self.secret.as_slice());
        let tag = hmac::sign(&key, &counter);
        let bytes = tag.as_ref();
        let offset = usize::from(bytes[19] & 0x0F);
        let bin = (u32::from(bytes[offset] & 0x7F) << 24)
            | (u32::from(bytes[offset + 1]) << 16)
            | (u32::from(bytes[offset + 2]) << 8)
            | u32::from(bytes[offset + 3]);
        format!("{:06}", bin % 1_000_000)
    }

    pub fn verify_at(&self, candidate: &str, unix_secs: i64) -> Option<i64> {
        let trimmed = candidate.trim();
        if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let current_step = unix_secs / 30;
        let mut matched: Option<i64> = None;
        for delta in -1..=1 {
            let step = current_step + delta;
            if step < 0 {
                continue;
            }
            let expected = self.code_for_step(step);
            if constant_time_eq(expected.as_bytes(), trimmed.as_bytes()) {
                matched = Some(step);
            }
        }
        matched
    }
}

pub struct TotpVerifier {
    secret: TotpSecret,
    last_step: AtomicI64,
}

impl TotpVerifier {
    pub fn from_base32(b32: &str) -> Result<Self, String> {
        Ok(Self {
            secret: TotpSecret::from_base32(b32)?,
            last_step: AtomicI64::new(-1),
        })
    }

    pub fn verify_at_no_replay(&self, code: &str, unix_secs: i64) -> bool {
        let Some(step) = self.secret.verify_at(code, unix_secs) else {
            return false;
        };
        let mut prev = self.last_step.load(Ordering::Acquire);
        loop {
            if step <= prev {
                return false;
            }
            match self
                .last_step
                .compare_exchange(prev, step, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => prev = actual,
            }
        }
    }

    pub fn verify_now_no_replay(&self, code: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.verify_at_no_replay(code, now)
    }
}
