//
// PBKDF2 derivation
//
use std::num::NonZeroU32;

use std::sync::OnceLock;

use data_encoding::{BASE64URL_NOPAD, Encoding, HEXLOWER};
use ring::{aead, digest, hmac, pbkdf2};

const DIGEST_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const OUTPUT_LEN: usize = digest::SHA256_OUTPUT_LEN;

pub fn hash_password(secret: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; OUTPUT_LEN]; // Initialize array with zeros

    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::derive(DIGEST_ALG, iterations, salt, secret, &mut out);

    out
}

pub fn verify_password_hash(secret: &[u8], salt: &[u8], previous: &[u8], iterations: u32) -> bool {
    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::verify(DIGEST_ALG, iterations, salt, secret, previous).is_ok()
}

//
// HMAC
//
pub fn hmac_sign(key: &str, data: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
    let signature = hmac::sign(&key, data.as_bytes());

    HEXLOWER.encode(signature.as_ref())
}

//
// Random values
//

/// Return an array holding `N` random bytes.
pub fn get_random_bytes<const N: usize>() -> [u8; N] {
    use ring::rand::{SecureRandom, SystemRandom};

    let mut array = [0; N];
    SystemRandom::new().fill(&mut array).expect("Error generating random values");

    array
}

/// Encode random bytes using the provided function.
pub fn encode_random_bytes<const N: usize>(e: &Encoding) -> String {
    e.encode(&get_random_bytes::<N>())
}

/// Generates a random string over a specified alphabet.
pub fn get_random_string(alphabet: &[u8], num_chars: usize) -> String {
    // Ref: https://rust-lang-nursery.github.io/rust-cookbook/algorithms/randomness.html
    use rand::RngExt;
    let mut rng = rand::rng();

    (0..num_chars)
        .map(|_| {
            let i = rng.random_range(0..alphabet.len());
            char::from(alphabet[i])
        })
        .collect()
}

/// Generates a random numeric string.
pub fn get_random_string_numeric(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789";
    get_random_string(ALPHABET, num_chars)
}

/// Generates a random alphanumeric string.
pub fn get_random_string_alphanum(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                              abcdefghijklmnopqrstuvwxyz\
                              0123456789";
    get_random_string(ALPHABET, num_chars)
}

pub fn generate_id<const N: usize>() -> String {
    encode_random_bytes::<N>(&HEXLOWER)
}

pub fn generate_send_file_id() -> String {
    // Send File IDs are globally scoped, so make them longer to avoid collisions.
    generate_id::<32>() // 256 bits
}

use crate::db::models::AttachmentId;
pub fn generate_attachment_id() -> AttachmentId {
    // Attachment IDs are scoped to a cipher, so they can be smaller.
    AttachmentId(generate_id::<10>()) // 80 bits
}

/// Generates a numeric token for email-based verifications.
pub fn generate_email_token(token_size: u8) -> String {
    get_random_string_numeric(token_size as usize)
}

/// Generates a personal API key.
/// Upstream uses 30 chars, which is ~178 bits of entropy.
pub fn generate_api_key() -> String {
    get_random_string_alphanum(30)
}

//
// Constant time compare
//
pub fn ct_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(a: T, b: U) -> bool {
    use subtle::ConstantTimeEq;
    a.as_ref().ct_eq(b.as_ref()).into()
}

//
// SHA256
//
pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, data).as_ref())
}

//
// Stored secrets
//
// Hashed: values the server only compares (refresh tokens). Sealed: values it must read back
// (2FA data, recovery code, API keys). The AES-256-GCM key is derived from the RSA signing key, so
// it is never in the database; the AAD binds a blob to its table, column and row.
//
const HASH_PREFIX: &str = "sha256:";
const SEAL_PREFIX: &str = "kvs1:";
static SEAL_KEY: OnceLock<aead::LessSafeKey> = OnceLock::new();

fn derive_seal_key(rsa_pem: &[u8]) -> aead::LessSafeKey {
    let k = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, rsa_pem), b"ky-vault-seal/v1");
    aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, k.as_ref()).expect("32-byte key"))
}

pub fn init_seal_key(rsa_pem: &[u8]) -> bool {
    SEAL_KEY.set(derive_seal_key(rsa_pem)).is_ok()
}

fn seal_key() -> &'static aead::LessSafeKey {
    #[cfg(test)]
    return SEAL_KEY.get_or_init(|| derive_seal_key(b"test-rsa-key"));
    #[cfg(not(test))]
    SEAL_KEY.get().expect("seal key is initialised at startup")
}

fn seal_aad(table: &str, column: &str, row: &str) -> aead::Aad<Vec<u8>> {
    aead::Aad::from(format!("{table}\0{column}\0{row}").into_bytes())
}

pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(SEAL_PREFIX)
}

/// Seals `plain` for one row. An already sealed value is returned as is, so it is never sealed twice.
pub fn seal(table: &str, column: &str, row: &str, plain: &str) -> String {
    if is_sealed(plain) {
        return plain.to_owned();
    }
    let nonce_bytes = get_random_bytes::<12>();
    let mut buf = plain.as_bytes().to_vec();
    seal_key()
        .seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(nonce_bytes),
            seal_aad(table, column, row),
            &mut buf,
        )
        .expect("AES-GCM seal");
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&buf);
    format!("{SEAL_PREFIX}{}", BASE64URL_NOPAD.encode(&out))
}

/// Opens a value sealed for this row. A value without the prefix is a pre-sealing row and is
/// returned as is; a sealed value that fails to open (wrong row, tampered, other key) is `None`.
pub fn open(table: &str, column: &str, row: &str, stored: &str) -> Option<String> {
    let Some(b64) = stored.strip_prefix(SEAL_PREFIX) else {
        return Some(stored.to_owned());
    };
    let mut buf = BASE64URL_NOPAD.decode(b64.as_bytes()).ok()?;
    if buf.len() < 12 + aead::AES_256_GCM.tag_len() {
        return None;
    }
    let mut ct = buf.split_off(12);
    let nonce = aead::Nonce::try_assume_unique_for_key(&buf).ok()?;
    let plain = seal_key().open_in_place(nonce, seal_aad(table, column, row), &mut ct).ok()?;
    String::from_utf8(plain.to_vec()).ok()
}

pub fn is_hashed(stored: &str) -> bool {
    stored.starts_with(HASH_PREFIX)
}

/// The stored form of a refresh token. Idempotent on an already hashed value.
pub fn hash_token(token: &str) -> String {
    if is_hashed(token) {
        token.to_owned()
    } else {
        format!("{HASH_PREFIX}{}", sha256_hex(token.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trip_and_stored_bytes_differ() {
        let sealed = seal("users", "api_key", "u1", "SECRETSECRET");
        assert!(is_sealed(&sealed));
        assert!(!sealed.contains("SECRETSECRET"));
        assert_eq!(open("users", "api_key", "u1", &sealed).as_deref(), Some("SECRETSECRET"));
        // A fresh nonce every time
        assert_ne!(sealed, seal("users", "api_key", "u1", "SECRETSECRET"));
    }

    #[test]
    fn sealed_value_does_not_open_on_another_row_column_or_table() {
        let sealed = seal("users", "api_key", "u1", "k");
        assert_eq!(open("users", "api_key", "u2", &sealed), None);
        assert_eq!(open("users", "totp_recover", "u1", &sealed), None);
        assert_eq!(open("twofactor", "api_key", "u1", &sealed), None);
    }

    #[test]
    fn tampered_or_truncated_blob_is_refused() {
        let sealed = seal("users", "api_key", "u1", "k");
        let mut bytes = sealed.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert_eq!(open("users", "api_key", "u1", &String::from_utf8(bytes).unwrap()), None);
        assert_eq!(open("users", "api_key", "u1", "kvs1:AAAA"), None);
    }

    #[test]
    fn sealing_is_never_applied_twice() {
        let sealed = seal("users", "api_key", "u1", "k");
        assert_eq!(seal("users", "api_key", "u1", &sealed), sealed);
    }

    #[test]
    fn unsealed_legacy_value_is_read_as_is() {
        assert_eq!(open("users", "api_key", "u1", "legacyplaintext").as_deref(), Some("legacyplaintext"));
    }

    #[test]
    fn token_hash_is_stable_and_idempotent() {
        let h = hash_token("tok");
        assert!(is_hashed(&h));
        assert!(!h.contains("tok"));
        assert_eq!(hash_token("tok"), h);
        assert_eq!(hash_token(&h), h);
    }
}
