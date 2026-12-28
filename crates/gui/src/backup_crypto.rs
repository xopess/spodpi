use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::io::Read;

const MAGIC: &[u8; 10] = b"SPODPIENC1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 16;
const TAG_LEN: usize = 32;
const PBKDF2_ITERS: u32 = 100_000;

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let derive_block = |block_idx: u32| -> [u8; 32] {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha256(password, &msg);
        let mut out = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (o, b) in out.iter_mut().zip(u.iter()) {
                *o ^= *b;
            }
        }
        out
    };
    (derive_block(1), derive_block(2))
}

fn apply_keystream(enc_key: &[u8; 32], nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
    for (counter, chunk) in data.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(nonce);
        h.update((counter as u64).to_be_bytes());
        let block = h.finalize();
        for (b, k) in chunk.iter_mut().zip(block.iter()) {
            *b ^= *k;
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    let mut f = std::fs::File::open("/dev/urandom").context("/dev/urandom açılamadı")?;
    f.read_exact(&mut buf).context("Rastgele bayt okunamadı")?;
    Ok(buf)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn encrypt_backup(plaintext: &[u8], password: &str) -> Result<Vec<u8>> {
    ensure!(!password.is_empty(), "Şifreleme parolası boş olamaz");
    let salt: [u8; SALT_LEN] = random_bytes()?;
    let nonce: [u8; NONCE_LEN] = random_bytes()?;
    let (enc_key, mac_key) = pbkdf2_sha256(password.as_bytes(), &salt, PBKDF2_ITERS);
    let mut ciphertext = plaintext.to_vec();
    apply_keystream(&enc_key, &nonce, &mut ciphertext);

    let mut mac_input = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    mac_input.extend_from_slice(MAGIC);
    mac_input.extend_from_slice(&salt);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&mac_key, &mac_input);

    let mut out =
        Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn is_encrypted_backup(bytes: &[u8]) -> bool {
    bytes.len() >= MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN && &bytes[..MAGIC.len()] == MAGIC
}

pub fn decrypt_backup(bytes: &[u8], password: &str) -> Result<Vec<u8>> {
    ensure!(is_encrypted_backup(bytes), "Geçersiz şifreli yedek biçimi");
    ensure!(!password.is_empty(), "Parola boş olamaz");
    let salt = &bytes[MAGIC.len()..MAGIC.len() + SALT_LEN];
    let nonce_start = MAGIC.len() + SALT_LEN;
    let nonce: [u8; NONCE_LEN] = bytes[nonce_start..nonce_start + NONCE_LEN]
        .try_into()
        .unwrap();
    let tag_start = nonce_start + NONCE_LEN;
    let tag = &bytes[tag_start..tag_start + TAG_LEN];
    let ciphertext = &bytes[tag_start + TAG_LEN..];

    let (enc_key, mac_key) = pbkdf2_sha256(password.as_bytes(), salt, PBKDF2_ITERS);
    let mut mac_input = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    mac_input.extend_from_slice(MAGIC);
    mac_input.extend_from_slice(salt);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(ciphertext);
    let expected = hmac_sha256(&mac_key, &mac_input);
    if !constant_time_eq(tag, &expected) {
        bail!("Parola yanlış veya şifreli yedek dosyası bozulmuş");
    }

    let mut plaintext = ciphertext.to_vec();
    apply_keystream(&enc_key, &nonce, &mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_backup_roundtrip_and_tamper_detection() {
        let data = b"theme = \"dark\"\n[profile]\ndns = \"dot\"\n";
        let enc = encrypt_backup(data, "cok-guclu-parola-123").unwrap();
        assert!(is_encrypted_backup(&enc));
        assert_eq!(decrypt_backup(&enc, "cok-guclu-parola-123").unwrap(), data);
        assert!(decrypt_backup(&enc, "yanlis-parola").is_err());

        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_backup(&tampered, "cok-guclu-parola-123").is_err());
    }
}
