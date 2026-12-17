use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};

pub const ENC_PREFIX_V1: &str = "enc:v1:";
pub const SN_004_PREFIX: &str = "004:";
const VAULT_KEY_AAD: &[u8] = b"rnotes:vault-key:v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub salt_b64: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Production Argon2id parameters (64 MiB RAM, 3 iterations).
    pub fn new_random() -> AppResult<Self> {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt)
            .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;
        Ok(Self {
            salt_b64: B64.encode(salt),
            mem_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        })
    }

    #[cfg(test)]
    pub fn new_fast_for_test() -> Self {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt).expect("rng");
        Self {
            salt_b64: B64.encode(salt),
            mem_kib: 4_096,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// Official Standard Notes Protocol `004` `key_params` object used in backups and `/v1/auth/params`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sn004KeyParams {
    pub identifier: String,
    pub pw_nonce: String,
    #[serde(default = "default_004_version")]
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    /// Optional KDF cost overrides so unit tests remain fast while production uses 64 MiB / 5 iters.
    #[serde(default = "default_sn004_mem_kib")]
    pub mem_kib: u32,
    #[serde(default = "default_sn004_iters")]
    pub iterations: u32,
}

fn default_004_version() -> String {
    "004".to_string()
}

fn default_sn004_mem_kib() -> u32 {
    65_536
}

fn default_sn004_iters() -> u32 {
    5
}

impl Sn004KeyParams {
    pub fn new_random(identifier: &str) -> AppResult<Self> {
        let mut nonce_raw = [0u8; 32];
        getrandom::getrandom(&mut nonce_raw)
            .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;
        Ok(Self {
            identifier: if identifier.trim().is_empty() {
                "local@rnotes".to_string()
            } else {
                identifier.trim().to_lowercase()
            },
            pw_nonce: hex_encode(&nonce_raw),
            version: "004".to_string(),
            origination: Some("registration".to_string()),
            created: None,
            mem_kib: 65_536,
            iterations: 5,
        })
    }

    #[cfg(test)]
    pub fn new_fast_for_test(identifier: &str) -> Self {
        let mut nonce_raw = [0u8; 16];
        getrandom::getrandom(&mut nonce_raw).expect("rng");
        Self {
            identifier: identifier.trim().to_lowercase(),
            pw_nonce: hex_encode(&nonce_raw),
            version: "004".to_string(),
            origination: Some("registration".to_string()),
            created: None,
            mem_kib: 4_096,
            iterations: 1,
        }
    }
}

/// Output of Standard Notes Protocol `004` 512-bit Argon2id split derivation:
/// - `master_key`: 32-byte local root key (NEVER leaves the client)
/// - `server_password`: 64-char hex password sent to `/v1/auth` or `/v1/auth/sign_in`
pub struct Sn004DerivedRoot {
    pub master_key: Zeroizing<[u8; 32]>,
    #[allow(dead_code)]
    pub server_password: Zeroizing<String>,
}

/// Derives `(master_key, server_password)` according to Standard Notes `004` specification:
/// `salt = SHA256(lowercase(identifier) + ":" + pw_nonce)[0..16]`, Argon2id -> 64 bytes.
pub fn derive_sn004_root_keys(password: &str, kp: &Sn004KeyParams) -> AppResult<Sn004DerivedRoot> {
    if password.is_empty() {
        return Err(AppError::Validation("Passcode cannot be empty".into()));
    }
    let seed = format!("{}:{}", kp.identifier.trim().to_lowercase(), kp.pw_nonce);
    let digest = Sha256::digest(seed.as_bytes());
    let salt_16 = &digest[..16];

    let mem = kp.mem_kib.max(4_096);
    let iters = kp.iterations.max(1);
    let params = Params::new(mem, iters, 1, Some(64))
        .map_err(|e| AppError::Crypto(format!("Invalid SN004 Argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut derived = Zeroizing::new([0u8; 64]);
    argon2
        .hash_password_into(password.as_bytes(), salt_16, derived.as_mut())
        .map_err(|e| AppError::Crypto(format!("SN004 Argon2id failed: {e}")))?;

    let mut master_key = Zeroizing::new([0u8; 32]);
    master_key.copy_from_slice(&derived[..32]);
    let server_password = Zeroizing::new(hex_encode(&derived[32..64]));

    Ok(Sn004DerivedRoot {
        master_key,
        server_password,
    })
}

/// Encrypts a UTF-8 string using official Standard Notes `004` format:
/// `004:<nonce_hex_48>:<ciphertext_b64>:<authenticated_data_b64>`
/// where `aad = authenticated_data_b64.as_bytes()` and `authenticated_data` JSON contains `{"u": uuid, "v": "004"}`.
pub fn sn004_encrypt_string(
    key_32: &[u8; 32],
    item_uuid: &str,
    plaintext: &str,
    extra_auth_data: Option<Value>,
) -> AppResult<String> {
    let aad_obj = match extra_auth_data {
        Some(Value::Object(mut map)) => {
            map.insert("u".to_string(), Value::String(item_uuid.to_string()));
            map.insert("v".to_string(), Value::String("004".to_string()));
            Value::Object(map)
        }
        _ => json!({
            "u": item_uuid,
            "v": "004"
        }),
    };
    let aad_json = serde_json::to_string(&aad_obj)?;
    let aad_b64 = B64.encode(aad_json.as_bytes());

    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key_32));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: aad_b64.as_bytes(),
            },
        )
        .map_err(|_| AppError::Crypto("SN004 XChaCha20-Poly1305 encrypt failure".into()))?;

    Ok(format!(
        "004:{}:{}:{}",
        hex_encode(&nonce),
        B64.encode(ct),
        aad_b64
    ))
}

/// Decrypts an official Standard Notes `004:<nonce>:<ct_b64>:<aad_b64>` (or 5-part variant) string,
/// verifying that the authenticated UUID inside `aad_b64` matches `expected_uuid`!
pub fn sn004_decrypt_string(
    key_32: &[u8; 32],
    expected_uuid: &str,
    cipher_str: &str,
) -> AppResult<String> {
    let parts: Vec<&str> = cipher_str.split(':').collect();
    let (nonce_part, ct_part, aad_b64) = match parts.as_slice() {
        ["004", nonce, ct, aad] => (*nonce, *ct, *aad),
        ["004", _auth_hash, nonce, ct, aad] => (*nonce, *ct, *aad),
        _ => {
            return Err(AppError::Crypto(
                "Invalid Standard Notes 004 ciphertext segments".into(),
            ));
        }
    };

    // Verify authenticated data JSON embeds the expected item UUID (prevents item-swap attacks)
    let aad_decoded = B64
        .decode(aad_b64)
        .map_err(|e| AppError::Crypto(format!("Invalid SN004 AAD base64: {e}")))?;
    if let Ok(aad_val) = serde_json::from_slice::<Value>(&aad_decoded)
        && let Some(embedded_u) = aad_val.get("u").and_then(Value::as_str)
        && !expected_uuid.is_empty()
        && embedded_u != expected_uuid
    {
        return Err(AppError::Crypto(
            "SN004 AAD UUID mismatch (tampered item)".into(),
        ));
    }

    let nonce_bytes = decode_hex_or_b64_24(nonce_part)?;
    let ct_bytes = B64
        .decode(ct_part)
        .map_err(|e| AppError::Crypto(format!("Invalid SN004 ciphertext base64: {e}")))?;

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key_32));
    // Official sncrypto authenticates `aad_b64.as_bytes()`; fallback to `aad_decoded` for custom exporters
    let plain_bytes = cipher
        .decrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct_bytes,
                aad: aad_b64.as_bytes(),
            },
        )
        .or_else(|_| {
            cipher.decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct_bytes,
                    aad: &aad_decoded,
                },
            )
        })
        .map_err(|_| {
            AppError::Crypto("SN004 AEAD decryption failed (wrong key or tampered)".into())
        })?;

    String::from_utf8(plain_bytes)
        .map_err(|e| AppError::Crypto(format!("Invalid UTF-8 inside SN004 payload: {e}")))
}

/// Encrypts an item's JSON payload using a fresh per-item random 256-bit key wrapped by `items_key`,
/// returning `(encrypted_content_004, enc_item_key_004)` exactly as required by Standard Notes `004`!
pub fn sn004_encrypt_item_payload(
    items_key: &[u8; 32],
    item_uuid: &str,
    plaintext_json: &str,
) -> AppResult<(String, String)> {
    let mut item_key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(item_key.as_mut())
        .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;
    let item_key_hex = Zeroizing::new(hex_encode(item_key.as_ref()));

    let enc_item_key = sn004_encrypt_string(items_key, item_uuid, &item_key_hex, None)?;
    let enc_content = sn004_encrypt_string(&item_key, item_uuid, plaintext_json, None)?;
    Ok((enc_content, enc_item_key))
}

/// Decrypts an item's `(encrypted_content_004, enc_item_key_004)` pair using `items_key`.
pub fn sn004_decrypt_item_payload(
    items_key: &[u8; 32],
    item_uuid: &str,
    encrypted_content: &str,
    enc_item_key: &str,
) -> AppResult<String> {
    let unwrapped_key_str =
        Zeroizing::new(sn004_decrypt_string(items_key, item_uuid, enc_item_key)?);
    let item_key = decode_key_32(&unwrapped_key_str)?;
    sn004_decrypt_string(&item_key, item_uuid, encrypted_content)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(hex_str: &str) -> AppResult<Vec<u8>> {
    let clean = hex_str.trim();
    if !clean.len().is_multiple_of(2) {
        return Err(AppError::Crypto("Odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2])
            .map_err(|_| AppError::Crypto("Non-ASCII hex".into()))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| AppError::Crypto("Invalid hex digit".into()))?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

pub fn decode_key_32(raw: &str) -> AppResult<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 64 {
        hex_decode(trimmed)?
    } else {
        B64.decode(trimmed)
            .map_err(|e| AppError::Crypto(format!("Invalid 32-byte key encoding: {e}")))?
    };
    if bytes.len() != 32 {
        return Err(AppError::Crypto(format!(
            "Expected 32-byte key, got {}",
            bytes.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn decode_hex_or_b64_24(raw: &str) -> AppResult<[u8; 24]> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len() == 48 {
        hex_decode(trimmed)?
    } else {
        B64.decode(trimmed)
            .map_err(|e| AppError::Crypto(format!("Invalid 24-byte XNonce: {e}")))?
    };
    if bytes.len() != 24 {
        return Err(AppError::Crypto("XNonce must be 24 bytes".into()));
    }
    let mut arr = [0u8; 24];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

/// Stored inside `app_meta` (`key = 'vault_envelope'`) when local encryption is enabled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultKeyEnvelope {
    pub version: u32,
    pub kdf: KdfParams,
    pub nonce_b64: String,
    pub wrapped_key_b64: String,
}

/// Holds the unwrapped 256-bit Vault Root / Items Key in RAM; automatically zeroized on drop or lock.
#[derive(Clone)]
pub struct VaultSession {
    root_key: Zeroizing<[u8; 32]>,
}

impl VaultSession {
    pub fn raw_items_key(&self) -> &[u8; 32] {
        &self.root_key
    }

    /// Generates a brand new random 256-bit Vault Root Key and wraps it with `passcode`.
    pub fn create_new(passcode: &str, kdf: KdfParams) -> AppResult<(Self, VaultKeyEnvelope)> {
        if passcode.trim().is_empty() {
            return Err(AppError::Validation("Passcode cannot be empty".into()));
        }
        let mut raw_root = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(raw_root.as_mut())
            .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;

        let session = Self { root_key: raw_root };
        let envelope = session.wrap_with_passcode(passcode, kdf)?;
        Ok((session, envelope))
    }

    /// Unlocks an existing `VaultKeyEnvelope` using `passcode`.
    pub fn unlock(passcode: &str, envelope: &VaultKeyEnvelope) -> AppResult<Self> {
        let master_key = derive_master_key(passcode, &envelope.kdf)?;
        let nonce_bytes = B64
            .decode(&envelope.nonce_b64)
            .map_err(|e| AppError::Crypto(format!("Invalid envelope nonce: {e}")))?;
        if nonce_bytes.len() != 24 {
            return Err(AppError::Crypto("Invalid XChaCha20 nonce length".into()));
        }
        let wrapped = B64
            .decode(&envelope.wrapped_key_b64)
            .map_err(|e| AppError::Crypto(format!("Invalid wrapped key: {e}")))?;

        let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key.as_ref()));
        let decrypted = cipher
            .decrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &wrapped,
                    aad: VAULT_KEY_AAD,
                },
            )
            .map_err(|_| AppError::Crypto("Incorrect passcode".into()))?;

        if decrypted.len() != 32 {
            return Err(AppError::Crypto("Corrupted vault root key".into()));
        }
        let mut root_key = Zeroizing::new([0u8; 32]);
        root_key.copy_from_slice(&decrypted);
        Ok(Self { root_key })
    }

    /// Re-wraps the existing Vault Root Key under a new passcode in O(1) time.
    pub fn wrap_with_passcode(
        &self,
        new_passcode: &str,
        kdf: KdfParams,
    ) -> AppResult<VaultKeyEnvelope> {
        let master_key = derive_master_key(new_passcode, &kdf)?;
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;

        let cipher = XChaCha20Poly1305::new(Key::from_slice(master_key.as_ref()));
        let wrapped = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: self.root_key.as_ref(),
                    aad: VAULT_KEY_AAD,
                },
            )
            .map_err(|_| AppError::Crypto("Failed to wrap vault key".into()))?;

        Ok(VaultKeyEnvelope {
            version: 1,
            kdf,
            nonce_b64: B64.encode(nonce),
            wrapped_key_b64: B64.encode(wrapped),
        })
    }

    /// Encrypts a UTF-8 string field bound to `aad_id` using official SN `004:<nonce_hex>:<ct_b64>:<aad_b64>`.
    pub fn encrypt_str(&self, aad_id: &str, plaintext: &str) -> AppResult<String> {
        sn004_encrypt_string(&self.root_key, aad_id, plaintext, None)
    }

    /// Decrypts either an official `004:...` field, a legacy `enc:v1:...` field, or passes through plaintext.
    pub fn decrypt_str(&self, aad_id: &str, maybe_cipher: &str) -> AppResult<String> {
        if maybe_cipher.starts_with(SN_004_PREFIX) {
            return sn004_decrypt_string(&self.root_key, aad_id, maybe_cipher);
        }
        let Some(rest) = maybe_cipher.strip_prefix(ENC_PREFIX_V1) else {
            return Ok(maybe_cipher.to_string());
        };
        let Some((nonce_b64, ct_b64)) = rest.split_once(':') else {
            return Err(AppError::Crypto("Malformed encrypted field".into()));
        };
        let nonce = B64
            .decode(nonce_b64)
            .map_err(|e| AppError::Crypto(format!("Invalid field nonce: {e}")))?;
        let ct = B64
            .decode(ct_b64)
            .map_err(|e| AppError::Crypto(format!("Invalid field ciphertext: {e}")))?;
        if nonce.len() != 24 {
            return Err(AppError::Crypto("Invalid field nonce length".into()));
        }

        let mut combined = Vec::with_capacity(24 + ct.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&ct);

        let bytes = self.decrypt_bytes(aad_id.as_bytes(), &combined)?;
        String::from_utf8(bytes)
            .map_err(|e| AppError::Crypto(format!("Decrypted UTF-8 invalid: {e}")))
    }

    /// Encrypts raw binary attachment bytes (`[24-byte XNonce || ciphertext + 16-byte Poly1305 tag]`).
    pub fn encrypt_bytes(&self, aad: &[u8], plaintext: &[u8]) -> AppResult<Vec<u8>> {
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| AppError::Crypto(format!("RNG failure: {e}")))?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.root_key.as_ref()));
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AppError::Crypto("Binary AEAD encryption failed".into()))?;

        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts raw binary attachment bytes produced by `encrypt_bytes`.
    pub fn decrypt_bytes(&self, aad: &[u8], payload: &[u8]) -> AppResult<Vec<u8>> {
        if payload.len() < 24 + 16 {
            return Err(AppError::Crypto("Encrypted binary too short".into()));
        }
        let (nonce, ct) = payload.split_at(24);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(self.root_key.as_ref()));
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .map_err(|_| {
                AppError::Crypto("AEAD authentication failed (tampered or wrong key)".into())
            })
    }
}

#[cfg(test)]
pub fn is_encrypted_str(val: &str) -> bool {
    val.starts_with(SN_004_PREFIX) || val.starts_with(ENC_PREFIX_V1)
}

pub fn derive_master_key(passcode: &str, kdf: &KdfParams) -> AppResult<Zeroizing<[u8; 32]>> {
    let salt = B64
        .decode(&kdf.salt_b64)
        .map_err(|e| AppError::Crypto(format!("Invalid KDF salt: {e}")))?;
    let params = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|e| AppError::Crypto(format!("Invalid Argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passcode.as_bytes(), &salt, out.as_mut())
        .map_err(|e| AppError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_xchacha20_roundtrip_and_passcode_rotation_work() {
        let kdf = KdfParams::new_fast_for_test();
        let (session, env) = VaultSession::create_new("rahasia-123", kdf).unwrap();

        let ct = session
            .encrypt_str("note-uuid-1", "Judul Rahasia 🚀")
            .unwrap();
        assert!(ct.starts_with("004:"));
        assert!(is_encrypted_str(&ct));
        assert!(!ct.contains("Rahasia"));

        // Wrong AAD (swap attack) must fail
        assert!(session.decrypt_str("note-uuid-2", &ct).is_err());

        // Wrong passcode must fail
        assert!(VaultSession::unlock("salah-passcode", &env).is_err());

        // Rotate passcode without re-encrypting ciphertext
        let rotated_env = session
            .wrap_with_passcode("passcode-baru-456", KdfParams::new_fast_for_test())
            .unwrap();
        let unlocked = VaultSession::unlock("passcode-baru-456", &rotated_env).unwrap();
        assert_eq!(
            unlocked.decrypt_str("note-uuid-1", &ct).unwrap(),
            "Judul Rahasia 🚀"
        );
    }

    #[test]
    fn official_sn004_split_kdf_and_per_item_key_envelope_roundtrip() {
        let kp = Sn004KeyParams::new_fast_for_test("alice@example.com");
        let root = derive_sn004_root_keys("correct-horse-battery-staple", &kp).unwrap();
        assert_eq!(root.server_password.len(), 64);

        let mut items_key = [0u8; 32];
        getrandom::getrandom(&mut items_key).unwrap();

        let (enc_content, enc_item_key) = sn004_encrypt_item_payload(
            &items_key,
            "item-uuid-99",
            r#"{"title":"SN004 Official","text":"Per-item key!"}"#,
        )
        .unwrap();
        assert!(enc_content.starts_with("004:"));
        assert!(enc_item_key.starts_with("004:"));

        // Tampered UUID must be rejected by AAD check
        assert!(
            sn004_decrypt_item_payload(&items_key, "wrong-uuid", &enc_content, &enc_item_key)
                .is_err()
        );

        let plain =
            sn004_decrypt_item_payload(&items_key, "item-uuid-99", &enc_content, &enc_item_key)
                .unwrap();
        assert!(plain.contains("Per-item key!"));
    }
}
