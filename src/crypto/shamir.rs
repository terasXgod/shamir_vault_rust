use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::gf256::Gf256;

#[derive(PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Share {
    /// Координата x в диапазоне 1..=255 (0 зарезервирован под секрет).
    pub index: u8,
    /// Значения P(index) для каждого байта секрета.
    pub values: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShamirError {
    EmptySecret,
    InvalidThreshold { threshold: usize, shares: usize },
    TooManyShares(usize),
    InsufficientShares { provided: usize, threshold: usize },
    DuplicateShareIndex(u8),
    ZeroShareIndex,
    MismatchedShareLengths,
    RandomnessUnavailable,
    MathError(&'static str),
}

fn eval_poly_gf256(coeffs: &[Gf256], x: Gf256) -> Gf256 {
    // Схема Горнера в GF(2^8): coeffs[0] + x * (coeffs[1] + x * (...))
    let mut acc = Gf256::ZERO;
    for coeff in coeffs.iter().rev() {
        acc = acc.gf_mul(x).gf_add(*coeff);
    }
    acc
}

fn split_byte(secret_byte: u8, threshold: usize, shares: &mut [Share]) -> Result<(), ShamirError> {
    let mut coeffs = Zeroizing::new(vec![Gf256::ZERO; threshold]);
    coeffs[0] = Gf256(secret_byte);

    let mut random_bytes = Zeroizing::new(vec![0u8; threshold - 1]);
    OsRng
        .try_fill_bytes(&mut random_bytes)
        .map_err(|_| ShamirError::RandomnessUnavailable)?;
    for (idx, b) in random_bytes.iter().enumerate() {
        coeffs[idx + 1] = Gf256(*b);
    }

    for (index, share) in shares.iter_mut().enumerate() {
        let x = Gf256((index + 1) as u8);
        let y = eval_poly_gf256(&coeffs, x);
        share.values.push(y.0);
    }

    Ok(())
}

pub fn split_secret(
    secret: &[u8],
    threshold: usize,
    total_shares: usize,
) -> Result<Vec<Share>, ShamirError> {
    if secret.is_empty() {
        return Err(ShamirError::EmptySecret);
    }
    if threshold == 0 || threshold > total_shares {
        return Err(ShamirError::InvalidThreshold {
            threshold,
            shares: total_shares,
        });
    }
    if total_shares > 255 {
        return Err(ShamirError::TooManyShares(total_shares));
    }

    let mut shares: Vec<Share> = (1..=total_shares)
        .map(|i| Share {
            index: i as u8,
            values: Zeroizing::new(Vec::with_capacity(secret.len())),
        })
        .collect();

    for &byte in secret {
        split_byte(byte, threshold, &mut shares)?;
    }

    Ok(shares)
}

fn recover_byte(shares: &[Share], byte_idx: usize) -> Result<u8, ShamirError> {
    let k = shares.len();
    let mut secret = Gf256::ZERO;

    for j in 0..k {
        let x_j = Gf256(shares[j].index);
        let y_j = Gf256(shares[j].values[byte_idx]);

        let mut num = Gf256::ONE;
        let mut den = Gf256::ONE;

        for (m, share) in shares.iter().enumerate() {
            if j == m {
                continue;
            }
            let x_m = Gf256(share.index);
            // В точке x = 0 числитель базисного полинома равен (0 - x_m) = -x_m = x_m в GF(2^8).
            num = num.gf_mul(x_m);
            // Знаменатель: (x_j - x_m)
            let diff = x_j.gf_sub(x_m);
            den = den.gf_mul(diff);
        }

        let basis = num.checked_div(den).map_err(ShamirError::MathError)?;
        secret = secret.gf_add(y_j.gf_mul(basis));
    }

    Ok(secret.0)
}

pub fn recover_secret(
    shares: &[Share],
    threshold: usize,
) -> Result<Zeroizing<Vec<u8>>, ShamirError> {
    if threshold == 0 {
        return Err(ShamirError::InvalidThreshold {
            threshold,
            shares: shares.len(),
        });
    }
    if shares.len() < threshold {
        return Err(ShamirError::InsufficientShares {
            provided: shares.len(),
            threshold,
        });
    }

    let selected = &shares[..threshold];
    let expected_len = selected[0].values.len();
    if expected_len == 0 {
        return Err(ShamirError::EmptySecret);
    }

    for i in 0..selected.len() {
        if selected[i].index == 0 {
            return Err(ShamirError::ZeroShareIndex);
        }
        if selected[i].values.len() != expected_len {
            return Err(ShamirError::MismatchedShareLengths);
        }
        for j in (i + 1)..selected.len() {
            if selected[i].index == selected[j].index {
                return Err(ShamirError::DuplicateShareIndex(selected[i].index));
            }
        }
    }

    let mut recovered = Zeroizing::new(Vec::with_capacity(expected_len));
    for byte_idx in 0..expected_len {
        recovered.push(recover_byte(selected, byte_idx)?);
    }

    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_recover_with_exact_threshold() {
        let secret = b"super-secret-master-key-32byte!!";
        let shares = split_secret(secret, 2, 3).unwrap();

        let recovered = recover_secret(&shares[..2], 2).unwrap();
        assert_eq!(&*recovered, secret);

        let recovered_other_pair = recover_secret(&shares[1..3], 2).unwrap();
        assert_eq!(&*recovered_other_pair, secret);
    }

    #[test]
    fn rejects_fewer_shares_than_threshold() {
        let secret = b"top-secret";
        let shares = split_secret(secret, 2, 3).unwrap();

        let err = recover_secret(&shares[..1], 2).unwrap_err();
        assert_eq!(
            err,
            ShamirError::InsufficientShares {
                provided: 1,
                threshold: 2,
            }
        );
    }

    #[test]
    fn rejects_zero_threshold_without_panicking() {
        assert_eq!(
            recover_secret(&[], 0).unwrap_err(),
            ShamirError::InvalidThreshold {
                threshold: 0,
                shares: 0,
            }
        );
    }
}
