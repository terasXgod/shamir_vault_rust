use shamir_vault::crypto::shamir::{recover_secret, split_secret};
use zeroize::Zeroize;

fn main() {
    let mut secret = b"my-master-secret-key".to_vec();
    let threshold = 2;
    let total = 3;

    let shares = split_secret(&secret, threshold, total).expect("failed to split secret");
    println!("Создано долей: {} (порог: {})", shares.len(), threshold);

    let mut restored = recover_secret(&shares[..threshold], threshold).expect("failed to recover secret");
    println!(
        "Восстановленный секрет совпал с исходным: {}",
        restored == secret
    );

    secret.zeroize();
    restored.zeroize();
}