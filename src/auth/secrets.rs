use super::*;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct TokengenSecret([u8; 32]);

impl fmt::Debug for TokengenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokengenSecret(..)")
    }
}

pub(crate) fn random_secret() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

impl TokengenSecret {
    pub(crate) fn random() -> Self {
        Self(random_secret())
    }
}

impl From<&str> for TokengenSecret {
    fn from(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"dufs-tokengen-secret-v1\0");
        hasher.update(secret.as_bytes());
        Self(hasher.finalize().into())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NonceSecret([u8; 32]);

impl fmt::Debug for NonceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NonceSecret(..)")
    }
}

impl NonceSecret {
    pub(crate) fn random() -> Self {
        Self(random_secret())
    }
    pub(crate) fn tag(&self, secs: u32, random: u64) -> [u8; 32] {
        let mut data = [0u8; 12];
        data[..4].copy_from_slice(&secs.to_be_bytes());
        data[4..].copy_from_slice(&random.to_be_bytes());
        hmac_sha256(&self.0, &data)
    }
}

impl From<&str> for NonceSecret {
    fn from(secret: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"dufs-nonce-secret-v1\0");
        hasher.update(secret.as_bytes());
        Self(hasher.finalize().into())
    }
}

pub(crate) fn hmac_sha256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    key_block[..key.len()].copy_from_slice(key);
    let mut ipad = [0x36; BLOCK_SIZE];
    let mut opad = [0x5c; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub(crate) fn derive_secret_key(secret: &TokengenSecret, user: &str, pass: &str) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"dufs-tokengen-key-v1\0");
    hasher.update(secret.0);
    hasher.update((user.len() as u64).to_be_bytes());
    hasher.update(user.as_bytes());
    hasher.update((pass.len() as u64).to_be_bytes());
    hasher.update(pass.as_bytes());
    SigningKey::from_bytes(&hasher.finalize().into())
}

/// Layout of a digest nonce: 8 hex digits of time, 16 hex digits of randomness
/// and 26 hex digits of HMAC. The random part keeps every challenge unique.
pub(crate) const NONCE_TIME_LEN: usize = 8;

pub(crate) const NONCE_RANDOM_LEN: usize = 16;

pub(crate) const NONCE_HASH_LEN: usize = 26;

pub(crate) const NONCE_HASH_OFFSET: usize = NONCE_TIME_LEN + NONCE_RANDOM_LEN;

pub(crate) const NONCE_LEN: usize = NONCE_HASH_OFFSET + NONCE_HASH_LEN;

pub(crate) const NONCE_MAX_CLOCK_SKEW_SECS: i64 = 2;

/// Check if a nonce is still valid.
/// Return an error if it was never valid
pub(crate) fn validate_nonce(
    nonce: &[u8],
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
) -> Result<bool> {
    validate_nonce_at(
        nonce,
        nonce_secret,
        digest_auth_timeout,
        unix_now().as_secs() as i64,
    )
}

pub(crate) fn validate_nonce_at(
    nonce: &[u8],
    nonce_secret: &NonceSecret,
    digest_auth_timeout: Duration,
    secs_now: i64,
) -> Result<bool> {
    if nonce.len() != NONCE_LEN || !nonce.iter().all(u8::is_ascii_hexdigit) {
        bail!("invalid nonce");
    }
    //parse hex
    let n = std::str::from_utf8(nonce)?;
    //get time and randomness
    if let (Ok(secs_nonce), Ok(random)) = (
        u32::from_str_radix(&n[..NONCE_TIME_LEN], 16),
        u64::from_str_radix(&n[NONCE_TIME_LEN..NONCE_HASH_OFFSET], 16),
    ) {
        // Check the tag before evaluating time so a forged nonce is not reported
        // as stale, while still tolerating only a small forward clock skew.
        let tag = hex::encode(nonce_secret.tag(secs_nonce, random));
        if constant_time_eq(
            &tag.as_bytes()[..NONCE_HASH_LEN],
            &n.as_bytes()[NONCE_HASH_OFFSET..],
        ) {
            let age = secs_now - i64::from(secs_nonce);
            if age < -NONCE_MAX_CLOCK_SKEW_SECS {
                bail!("nonce timestamp too far in future");
            }
            if age < 0 {
                return Ok(true);
            }
            return Ok(Duration::from_secs(age as u64) < digest_auth_timeout);
        }
    }
    bail!("invalid nonce");
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn create_nonce(nonce_secret: &NonceSecret) -> Result<String> {
    let secs = unix_now().as_secs() as u32;
    let mut random_bytes = [0u8; 8];
    random_bytes.copy_from_slice(&Uuid::new_v4().as_bytes()[..8]);
    let random = u64::from_be_bytes(random_bytes);
    Ok(build_nonce(nonce_secret, secs, random))
}

pub(crate) fn build_nonce(nonce_secret: &NonceSecret, secs: u32, random: u64) -> String {
    let tag = hex::encode(nonce_secret.tag(secs, random));
    format!("{:08x}{:016x}{}", secs, random, &tag[..NONCE_HASH_LEN])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::test_util::*;

    #[test]
    fn test_validate_nonce_no_panic() {
        let secret = test_nonce_secret();
        // a multi-byte UTF-8 char straddling the byte-8 boundary must not panic
        let mut nonce = b"0000000".to_vec();
        nonce.extend_from_slice("é".as_bytes());
        nonce.extend_from_slice(&[b'A'; NONCE_LEN - 9]);
        assert_eq!(nonce.len(), NONCE_LEN);
        assert!(validate_nonce(&nonce, &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());

        assert!(validate_nonce(b"short", &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());
        assert!(validate_nonce(&[0xff; NONCE_LEN], &secret, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());

        // a freshly created nonce still validates
        let nonce = create_nonce(&secret).unwrap();
        assert!(matches!(
            validate_nonce(nonce.as_bytes(), &secret, DEFAULT_DIGEST_AUTH_TIMEOUT),
            Ok(true)
        ));

        // nonces minted back to back must differ, even within the same second
        assert_ne!(nonce, create_nonce(&secret).unwrap());
    }

    #[test]
    fn test_nonce_secret_cross_instance() {
        let a = NonceSecret::from("shared-nonce-secret");
        let b = NonceSecret::from("shared-nonce-secret");
        let other = NonceSecret::from("other-secret");
        let nonce = build_nonce(&a, unix_now().as_secs() as u32, 42);
        assert!(validate_nonce(nonce.as_bytes(), &b, DEFAULT_DIGEST_AUTH_TIMEOUT).unwrap());
        assert!(validate_nonce(nonce.as_bytes(), &other, DEFAULT_DIGEST_AUTH_TIMEOUT).is_err());
    }

    #[test]
    fn test_validate_nonce_clock_skew() {
        let secret = test_nonce_secret();
        let now: i64 = 1_700_000_000;
        let timeout = Duration::from_secs(300);

        for skew in 0..=NONCE_MAX_CLOCK_SKEW_SECS {
            let nonce = build_nonce(&secret, (now + skew) as u32, 42);
            assert!(validate_nonce_at(nonce.as_bytes(), &secret, timeout, now).unwrap());
        }

        let far_future = build_nonce(&secret, (now + NONCE_MAX_CLOCK_SKEW_SECS + 1) as u32, 42);
        assert!(validate_nonce_at(far_future.as_bytes(), &secret, timeout, now).is_err());

        let forged_future = build_nonce(&NonceSecret::from("other-secret"), (now + 1) as u32, 42);
        assert!(validate_nonce_at(forged_future.as_bytes(), &secret, timeout, now).is_err());

        let expired = build_nonce(&secret, (now - timeout.as_secs() as i64) as u32, 42);
        assert!(!validate_nonce_at(expired.as_bytes(), &secret, timeout, now).unwrap());
    }

    #[test]
    fn test_nonce_secret_default_is_random_and_empty_rejected() {
        let a = NonceSecret::random();
        let b = NonceSecret::random();
        assert_ne!(a, b);
        let mut auth = AccessControl::new(&["user:pass@/:rw"]).unwrap();
        assert!(auth.set_nonce_secret("").is_err());
        assert!(auth.set_nonce_secret("   ").is_err());
    }
}
