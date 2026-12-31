use parsa::crypto_vault::{TotpSecret, TotpVerifier, VaultKey, is_encrypted_blob};

#[test]
fn test_vault_aead_seal_open_tamper_and_aad_binding() {
    assert!(VaultKey::derive_from_passphrase("short").is_err());
    let key = VaultKey::derive_from_passphrase("correct-horse-battery-staple").unwrap();
    let sealed = key.seal("parsa:state", br#"{"secret":"value"}"#).unwrap();
    assert!(is_encrypted_blob(&sealed));
    assert!(!String::from_utf8_lossy(&sealed).contains("value"));

    let opened = key.open("parsa:state", &sealed).unwrap();
    assert_eq!(opened.as_slice(), br#"{"secret":"value"}"#);

    assert!(key.open("parsa:ca_key", &sealed).is_err());

    let other = VaultKey::derive_from_passphrase("different-horse-battery-staple").unwrap();
    assert!(other.open("parsa:state", &sealed).is_err());

    let mut tampered = sealed.clone();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    assert!(key.open("parsa:state", &tampered).is_err());
}

#[test]
fn test_rfc6238_totp_vectors_drift_and_replay_protection() {
    let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let totp = TotpSecret::from_base32(b32).unwrap();
    assert_eq!(totp.code_for_step(59 / 30), "287082");
    assert_eq!(totp.code_for_step(1_111_111_109 / 30), "081804");
    assert_eq!(totp.code_for_step(1_234_567_890 / 30), "005924");

    let verifier = TotpVerifier::from_base32(b32).unwrap();
    assert!(verifier.verify_at_no_replay("287082", 59));
    assert!(!verifier.verify_at_no_replay("287082", 60));
    let next_code = totp.code_for_step(2);
    assert!(verifier.verify_at_no_replay(&next_code, 65));
    assert!(TotpSecret::from_base32("INVALID!").is_err());
    assert!(TotpSecret::from_base32("GEZDGNBV").is_err());
}
