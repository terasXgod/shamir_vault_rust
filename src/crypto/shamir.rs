use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::gf256::Gf256;

#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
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
    MathError(&'static str),
}

fn eval_poly_gf256(coeffs: &[Gf256], x: Gf256) -> Gf256 {
    // Схема Горнера в GF(2^8): coeffs[0] + x * (coeffs[1] + x * (...))
    let mut acc = Gf256::ZERO;
    for coeff in coeffs.iter().rev() {
        acc = acc.mul(x).add(*coeff);
    }
    acc
}

fn split_byte(secret_byte: u8, threshold: usize, total_shares: usize) -> Result<Vec<(u8, u8)>, ShamirError> {
    let mut coeffs = vec![Gf256::ZERO; threshold];
    coeffs[0] = Gf256(secret_byte);

    let mut random_bytes = vec![0u8; threshold - 1];
    OsRng.fill_bytes(&mut random_bytes);
    for (idx, b) in random_bytes.iter().enumerate() {
        coeffs[idx + 1] = Gf256(*b);
    }

    let mut points = Vec::with_capacity(total_shares);
    for i in 1..=total_shares {
        let x = Gf256(i as u8);
        let y = eval_poly_gf256(&coeffs, x);
        points.push((i as u8, y.0));
    }

    coeffs.zeroize();
    random_bytes.zeroize();

    Ok(points)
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
        let points = split_byte(byte, threshold, total_shares)?;
        for (share_idx, (_, y)) in points.into_iter().enumerate() {
            shares[share_idx].values.push(y);
        }
    }

    Ok(shares)
}

fn recover_byte(points: &[(u8, u8)]) -> Result<u8, ShamirError> {
    let k = points.len();
    let mut secret = Gf256::ZERO;

    for j in 0..k {
        let x_j = Gf256(points[j].0);
        let y_j = Gf256(points[j].1);

        let mut num = Gf256::ONE;
        let mut den = Gf256::ONE;

        for m in 0..k {
            if j == m {
                continue;
            }
            let x_m = Gf256(points[m].0);
            // В точке x = 0 числитель базисного полинома равен (0 - x_m) = -x_m = x_m в GF(2^8).
            num = num.mul(x_m);
            // Знаменатель: (x_j - x_m)
            let diff = x_j.sub(x_m);
            den = den.mul(diff);
        }

        let basis = num.div(den).map_err(ShamirError::MathError)?;
        secret = secret.add(y_j.mul(basis));
    }

    Ok(secret.0)
}

pub fn recover_secret(shares: &[Share], threshold: usize) -> Result<Vec<u8>, ShamirError> {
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

    let mut recovered = Vec::with_capacity(expected_len);
    for byte_idx in 0..expected_len {
        let mut points = Vec::with_capacity(threshold);
        for share in selected {
            points.push((share.index, share.values[byte_idx]));
        }
        recovered.push(recover_byte(&points)?);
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
        assert_eq!(recovered, secret);

        let recovered_other_pair = recover_secret(&shares[1..3], 2).unwrap();
        assert_eq!(recovered_other_pair, secret);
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
}