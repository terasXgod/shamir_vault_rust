use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Zeroize)]
pub struct Gf256(pub u8);

impl Gf256 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub fn gf_add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }

    pub fn gf_sub(self, rhs: Self) -> Self {
        self.gf_add(rhs)
    }

    pub fn gf_mul(self, rhs: Self) -> Self {
        let mut a = self.0;
        let mut b = rhs.0;
        let mut acc = 0u8;

        for _ in 0..8 {
            acc ^= a & 0u8.wrapping_sub(b & 1);
            let high_bit_set = a >> 7;
            a <<= 1;
            a ^= 0x1b & 0u8.wrapping_sub(high_bit_set);
            b >>= 1;
        }

        Self(acc)
    }

    pub fn pow(self, mut exp: u8) -> Self {
        let mut base = self;
        let mut result = Self::ONE;

        while exp > 0 {
            if (exp & 1) != 0 {
                result = result.gf_mul(base);
            }
            base = base.gf_mul(base);
            exp >>= 1;
        }
        result
    }

    pub fn inv(self) -> Result<Self, &'static str> {
        if self.0 == 0 {
            return Err("zero has no multiplicative inverse in GF(2^8)");
        }
        // a^(2^8 - 2) = a^254
        Ok(self.pow(254))
    }

    pub fn checked_div(self, rhs: Self) -> Result<Self, &'static str> {
        let inv = rhs.inv()?;
        Ok(self.gf_mul(inv))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_and_inv_identity() {
        for x in 1u8..=255 {
            let a = Gf256(x);
            let inv = a.inv().expect("non-zero element must be invertible");
            assert_eq!(a.gf_mul(inv), Gf256::ONE);
        }
    }

    #[test]
    fn div_recovers_dividend() {
        let a = Gf256(0x57);
        let b = Gf256(0x83);
        let q = a.checked_div(b).unwrap();
        assert_eq!(q.gf_mul(b), a);
    }

    #[test]
    fn multiplication_matches_known_aes_field_product() {
        assert_eq!(Gf256(0x57).gf_mul(Gf256(0x13)), Gf256(0xfe));
    }
}
