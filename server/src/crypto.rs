use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey};

pub const DIR_C2S: u8 = 0x01;
pub const DIR_S2C: u8 = 0x02;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("authentication failed")]
    AuthFailed,
    #[error("aead encryption/decryption failed")]
    AeadFailed,
    #[error("replay packet rejected: seq={0}")]
    ReplayRejected(u32),
    #[error("invalid handshake payload")]
    InvalidHandshake,
}

#[derive(Clone)]
pub struct SessionKeys {
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
}

/// Derive directional ChaCha20-Poly1305 keys from X25519 shared secret + ephemeral public keys.
pub fn derive_session_keys(
    shared_secret: &[u8; 32],
    client_eph_pub: &[u8; 32],
    server_eph_pub: &[u8; 32],
) -> SessionKeys {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_eph_pub);
    salt[32..].copy_from_slice(server_eph_pub);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = [0u8; 64];
    hk.expand(b"dnstunnel-v1-keys", &mut okm)
        .expect("64 bytes is valid HKDF length");

    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    c2s_key.copy_from_slice(&okm[..32]);
    s2c_key.copy_from_slice(&okm[32..]);
    SessionKeys { c2s_key, s2c_key }
}

pub fn build_nonce(direction: u8, seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[8..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub fn aead_encrypt(key: &[u8; 32], direction: u8, seq: u32, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::AeadFailed)?;
    let nonce_bytes = build_nonce(direction, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::AeadFailed)
}

pub fn aead_decrypt(key: &[u8; 32], direction: u8, seq: u32, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::AeadFailed)?;
    let nonce_bytes = build_nonce(direction, seq);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CryptoError::AeadFailed)
}

pub fn compute_init_tag(psk: &[u8], client_eph_pub: &[u8; 32], timestamp_sec: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"INIT");
    hasher.update(psk);
    hasher.update(client_eph_pub);
    hasher.update(timestamp_sec.to_be_bytes());
    hasher.finalize().into()
}

pub fn compute_resp_tag(
    psk: &[u8],
    server_eph_pub: &[u8; 32],
    client_eph_pub: &[u8; 32],
    session_id: u32,
    assigned_ip: [u8; 4],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"RESP");
    hasher.update(psk);
    hasher.update(server_eph_pub);
    hasher.update(client_eph_pub);
    hasher.update(session_id.to_be_bytes());
    hasher.update(assigned_ip);
    hasher.finalize().into()
}

/// Server-side X25519 handshake completion.
pub fn server_handshake(
    psk: &[u8],
    init_payload: &[u8],
    session_id: u32,
    assigned_ip: [u8; 4],
    now_sec: u64,
) -> Result<(SessionKeys, Vec<u8>), CryptoError> {
    if init_payload.len() != 72 {
        return Err(CryptoError::InvalidHandshake);
    }
    let client_eph_pub: [u8; 32] = init_payload[0..32].try_into().unwrap();
    let ts_sec = u64::from_be_bytes(init_payload[32..40].try_into().unwrap());
    let tag: [u8; 32] = init_payload[40..72].try_into().unwrap();

    // Allow +-120s clock skew for testing
    if now_sec.abs_diff(ts_sec) > 120 {
        return Err(CryptoError::AuthFailed);
    }
    let expected = compute_init_tag(psk, &client_eph_pub, ts_sec);
    if !constant_time_eq(&tag, &expected) {
        return Err(CryptoError::AuthFailed);
    }

    let server_secret = EphemeralSecret::random_from_rng(OsRng);
    let server_pub = PublicKey::from(&server_secret);
    let client_pub = PublicKey::from(client_eph_pub);
    let shared = server_secret.diffie_hellman(&client_pub);

    let keys = derive_session_keys(shared.as_bytes(), &client_eph_pub, server_pub.as_bytes());
    let resp_tag = compute_resp_tag(psk, server_pub.as_bytes(), &client_eph_pub, session_id, assigned_ip);

    let mut resp_payload = Vec::with_capacity(68);
    resp_payload.extend_from_slice(server_pub.as_bytes());
    resp_payload.extend_from_slice(&assigned_ip);
    resp_payload.extend_from_slice(&resp_tag);

    Ok((keys, resp_payload))
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 64-packet sliding replay window.
pub struct ReplayWindow {
    highest_seq: u32,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    pub fn check_and_update(&mut self, seq: u32) -> Result<(), CryptoError> {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }
        if seq > self.highest_seq {
            let shift = (seq - self.highest_seq) as usize;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            Ok(())
        } else {
            let diff = (self.highest_seq - seq) as usize;
            if diff >= 64 {
                return Err(CryptoError::ReplayRejected(seq));
            }
            let mask = 1u64 << diff;
            if (self.bitmap & mask) != 0 {
                return Err(CryptoError::ReplayRejected(seq));
            }
            self.bitmap |= mask;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_and_aead_roundtrip() {
        let psk = b"test-psk-secret";
        let client_secret = EphemeralSecret::random_from_rng(OsRng);
        let client_pub = PublicKey::from(&client_secret);
        let now = 1_700_000_000u64;
        let tag = compute_init_tag(psk, client_pub.as_bytes(), now);

        let mut init_payload = Vec::new();
        init_payload.extend_from_slice(client_pub.as_bytes());
        init_payload.extend_from_slice(&now.to_be_bytes());
        init_payload.extend_from_slice(&tag);

        let (srv_keys, resp_payload) =
            server_handshake(psk, &init_payload, 0x12345678, [10, 66, 0, 2], now).expect("handshake");
        assert_eq!(resp_payload.len(), 68);

        let srv_pub_bytes: [u8; 32] = resp_payload[0..32].try_into().unwrap();
        let srv_pub = PublicKey::from(srv_pub_bytes);
        let client_shared = client_secret.diffie_hellman(&srv_pub);
        let cli_keys = derive_session_keys(client_shared.as_bytes(), client_pub.as_bytes(), &srv_pub_bytes);

        let aad = b"header-aad";
        let ct = aead_encrypt(&cli_keys.c2s_key, DIR_C2S, 1, aad, b"ping-packet").unwrap();
        let pt = aead_decrypt(&srv_keys.c2s_key, DIR_C2S, 1, aad, &ct).unwrap();
        assert_eq!(pt, b"ping-packet");
    }

    #[test]
    fn replay_window_blocks_duplicates_and_old() {
        let mut rw = ReplayWindow::new();
        assert!(rw.check_and_update(10).is_ok());
        assert!(rw.check_and_update(10).is_err()); // duplicate
        assert!(rw.check_and_update(8).is_ok()); // out-of-order within window
        assert!(rw.check_and_update(8).is_err()); // duplicate
        assert!(rw.check_and_update(100).is_ok());
        assert!(rw.check_and_update(10).is_err()); // too old (>64 behind)
    }
}
