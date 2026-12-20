use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, OsRng},
};
use rand::RngCore;

use crate::secure::SecretBytes;

const NONCE_LEN: usize = 12;

#[derive(Debug)]
pub enum CipherError {
    InvalidKeyLength(usize),
    CiphertextTooShort,
    RandomnessUnavailable,
    EncryptionFailed,
    DecryptionFailed,
}

/// Шифрует `plaintext` 32-байтным `key`.
/// Возвращает `[12 байт nonce || шифртекст + тег]`.
pub fn encrypt(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CipherError> {
    if key.len() != 32 {
        return Err(CipherError::InvalidKeyLength(key.len()));
    }

    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| CipherError::EncryptionFailed)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|_| CipherError::RandomnessUnavailable)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CipherError::EncryptionFailed)?;

    // Склеиваем nonce и зашифрованные данные в один буфер
    let mut output = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

/// Расшифровывает данные, созданные функцией `encrypt`.
/// Возвращает буфер в `Zeroizing`, чтобы он затёрся при дропе.
pub fn decrypt(key: &[u8], payload: &[u8]) -> Result<SecretBytes, CipherError> {
    if key.len() != 32 {
        return Err(CipherError::InvalidKeyLength(key.len()));
    }
    if payload.len() < NONCE_LEN {
        return Err(CipherError::CiphertextTooShort);
    }

    let (nonce_bytes, ciphertext) = payload.split_at(NONCE_LEN);
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| CipherError::DecryptionFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CipherError::DecryptionFailed)?;

    Ok(SecretBytes::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_and_decrypt_roundtrip() {
        let key = [7u8; 32];
        let secret_data = b"my-secret-passwords-json";

        let encrypted = encrypt(&key, secret_data).unwrap();
        assert_ne!(encrypted, secret_data);

        let decrypted = decrypt(&key, &encrypted).unwrap();
        assert_eq!(&*decrypted, secret_data);
    }

    #[test]
    fn wrong_key_fails_decryption() {
        let key = [7u8; 32];
        let mut wrong_key = [7u8; 32];
        wrong_key[0] = 8;

        let encrypted = encrypt(&key, b"secret").unwrap();
        assert!(decrypt(&wrong_key, &encrypted).is_err());
    }
}
