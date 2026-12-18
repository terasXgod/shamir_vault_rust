use shamir_vault::crypto::shamir::{recover_secret, split_secret};
use shamir_vault::crypto::cipher::{encrypt, decrypt};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroize;

fn main() {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let threshold = 2;
    let total = 3;

    let shares = split_secret(&secret, threshold, total).expect("failed to split secret");
    println!("Создано долей: {} (порог: {})", shares.len(), threshold);

    let mut restored = recover_secret(&shares[..threshold], threshold).expect("failed to recover secret");
    println!(
        "Восстановленный секрет совпал с исходным: {}",
        restored == secret
    );

    let mut plaintext = "Привет, мир!".as_bytes().to_vec();
    println!("Исходный текст: {}", String::from_utf8_lossy(&plaintext));

    let answer = encrypt(&secret, &plaintext).expect("failed to encrypt text");
    println!("-----------------------");
    println!("Текст зашифрован ({} байт)", answer.len());

    let decrypted_plaintext =
        decrypt(&restored, &answer).expect("failed to decrypt text");

    println!(
        "Расшифрованный текст: {}",
        String::from_utf8_lossy(&decrypted_plaintext)
    );

    secret.zeroize();
    plaintext.zeroize();
    restored.zeroize();
}