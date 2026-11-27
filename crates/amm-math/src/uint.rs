//! Pure `#![no_std]` checked 256-bit (`U256`) and 512-bit (`U512`) unsigned integer
//! primitives, exact integer square roots (`isqrt_u128`, `isqrt_u256`), and
//! pool-favoring `mul_div_floor` / `mul_div_ceil` helpers.

use core::cmp::Ordering;
use core::fmt;

use crate::error::MathError;

/// Unsigned 256-bit integer stored as four little-endian `u64` limbs
/// (`limbs[0]` is least significant, `limbs[3]` is most significant).
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
#[repr(C)]
pub struct U256([u64; 4]);

/// Unsigned 512-bit intermediate product stored as eight little-endian `u64` limbs.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
#[repr(C)]
pub struct U512([u64; 8]);

impl U256 {
    /// Additive identity (`0`).
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    /// Multiplicative identity (`1`).
    pub const ONE: Self = Self([1, 0, 0, 0]);
    /// Maximum representable 256-bit unsigned integer (`2^256 - 1`).
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    /// Constructs a `U256` from four little-endian `u64` limbs.
    #[inline]
    pub const fn from_le_limbs(limbs: [u64; 4]) -> Self {
        Self(limbs)
    }

    /// Returns the underlying little-endian `u64` limbs.
    #[inline]
    pub const fn limbs(self) -> [u64; 4] {
        self.0
    }

    /// Constructs a `U256` from a `u64`.
    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    /// Constructs a `U256` from a `u128`.
    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    /// Returns `true` if `self == 0`.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    /// Narrowing conversion to `u128`, returning [`MathError::Overflow`] if `self > u128::MAX`.
    #[inline]
    pub const fn as_u128(self) -> Result<u128, MathError> {
        if self.0[2] != 0 || self.0[3] != 0 {
            return Err(MathError::Overflow);
        }
        Ok((self.0[0] as u128) | ((self.0[1] as u128) << 64))
    }

    /// Narrowing conversion to `u64`, returning [`MathError::Overflow`] if `self > u64::MAX`.
    #[inline]
    pub const fn as_u64(self) -> Result<u64, MathError> {
        if self.0[1] != 0 || self.0[2] != 0 || self.0[3] != 0 {
            return Err(MathError::Overflow);
        }
        Ok(self.0[0])
    }

    /// Number of leading zero bits (`0..=256`).
    #[inline]
    pub const fn leading_zeros(self) -> u32 {
        if self.0[3] != 0 {
            self.0[3].leading_zeros()
        } else if self.0[2] != 0 {
            64 + self.0[2].leading_zeros()
        } else if self.0[1] != 0 {
            128 + self.0[1].leading_zeros()
        } else {
            192 + self.0[0].leading_zeros()
        }
    }

    /// Minimum number of bits required to represent `self` (`0` for `ZERO`, `1..=256` otherwise).
    #[inline]
    pub const fn bits(self) -> u32 {
        256 - self.leading_zeros()
    }

    /// Returns bit `index` (`0..256`), or `false` if `index >= 256`.
    #[inline]
    pub const fn bit(self, index: u32) -> bool {
        if index >= 256 {
            return false;
        }
        let limb = (index / 64) as usize;
        let offset = index % 64;
        ((self.0[limb] >> offset) & 1) != 0
    }

    #[inline]
    fn set_bit(&mut self, index: u32) {
        if index < 256 {
            let limb = (index / 64) as usize;
            let offset = index % 64;
            self.0[limb] |= 1u64 << offset;
        }
    }

    #[inline]
    const fn shl_1_with_lsb(self, lsb: bool) -> Self {
        let b0 = if lsb { 1u64 } else { 0u64 };
        Self([
            (self.0[0] << 1) | b0,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    #[inline]
    fn wrapping_sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
            i += 1;
        }
        Self(out)
    }

    /// Checked 256-bit addition.
    #[inline]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        let mut i = 0;
        while i < 4 {
            let (s1, c1) = self.0[i].overflowing_add(rhs.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            out[i] = s2;
            carry = (c1 as u64) + (c2 as u64);
            i += 1;
        }
        if carry != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Checked 256-bit subtraction.
    #[inline]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        let mut i = 0;
        while i < 4 {
            let (d1, b1) = self.0[i].overflowing_sub(rhs.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = (b1 as u64) + (b2 as u64);
            i += 1;
        }
        if borrow != 0 {
            None
        } else {
            Some(Self(out))
        }
    }

    /// Exact widening multiplication returning the full 512-bit product (`self * rhs`).
    #[inline]
    pub fn widening_mul(self, rhs: Self) -> U512 {
        let mut out = [0u64; 8];
        let mut i = 0;
        while i < 4 {
            let mut carry = 0u128;
            let a = self.0[i] as u128;
            let mut j = 0;
            while j < 4 {
                let prod = a * (rhs.0[j] as u128) + (out[i + j] as u128) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
                j += 1;
            }
            out[i + 4] = carry as u64;
            i += 1;
        }
        U512(out)
    }

    /// Checked 256-bit multiplication, returning `None` if `self * rhs > U256::MAX`.
    #[inline]
    pub fn checked_mul(self, rhs: Self) -> Option<Self> {
        let wide = self.widening_mul(rhs);
        wide.as_u256()
    }

    /// Checked left shift by `shift` bits, returning `None` if `shift >= 256` or any `1` bit shifts out.
    #[inline]
    pub fn checked_shl(self, shift: u32) -> Option<Self> {
        if shift >= 256 {
            return if self.is_zero() && shift == 0 {
                Some(Self::ZERO)
            } else {
                None
            };
        }
        if shift == 0 || self.is_zero() {
            return Some(self);
        }
        if self.bits() + shift > 256 {
            return None;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            if i + word_shift < 4 {
                out[i + word_shift] |= self.0[i] << bit_shift;
            }
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                out[i + word_shift + 1] |= self.0[i] >> (64 - bit_shift);
            }
            i += 1;
        }
        Some(Self(out))
    }

    /// Logical right shift by `shift` bits (`0` if `shift >= 256`).
    #[inline]
    pub const fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        let mut i = word_shift;
        while i < 4 {
            out[i - word_shift] |= self.0[i] >> bit_shift;
            if bit_shift > 0 && i + 1 < 4 {
                out[i - word_shift] |= self.0[i + 1] << (64 - bit_shift);
            }
            i += 1;
        }
        Self(out)
    }

    /// Checked Euclidean division and remainder `(quotient, remainder)`.
    /// Returns `None` if `divisor == 0`.
    pub fn checked_div_rem(self, divisor: Self) -> Option<(Self, Self)> {
        if divisor.is_zero() {
            return None;
        }
        if self < divisor {
            return Some((Self::ZERO, self));
        }
        if divisor == Self::ONE {
            return Some((self, Self::ZERO));
        }
        // Fast path when both operands fit in u128.
        if self.0[2] == 0 && self.0[3] == 0 && divisor.0[2] == 0 && divisor.0[3] == 0 {
            let n = (self.0[0] as u128) | ((self.0[1] as u128) << 64);
            let d = (divisor.0[0] as u128) | ((divisor.0[1] as u128) << 64);
            return Some((Self::from_u128(n / d), Self::from_u128(n % d)));
        }

        let mut quotient = Self::ZERO;
        let mut rem = Self::ZERO;
        let mut i = self.bits();
        while i > 0 {
            i -= 1;
            let carry = (rem.0[3] >> 63) != 0;
            rem = rem.shl_1_with_lsb(self.bit(i));
            if carry || rem >= divisor {
                rem = rem.wrapping_sub(divisor);
                quotient.set_bit(i);
            }
        }
        Some((quotient, rem))
    }

    /// Checked floor division `floor(self / divisor)`.
    #[inline]
    pub fn checked_div(self, divisor: Self) -> Option<Self> {
        self.checked_div_rem(divisor).map(|(q, _)| q)
    }

    /// Checked ceiling division `ceil(self / divisor)`.
    #[inline]
    pub fn checked_div_ceil(self, divisor: Self) -> Option<Self> {
        let (q, r) = self.checked_div_rem(divisor)?;
        if r.is_zero() {
            Some(q)
        } else {
            q.checked_add(Self::ONE)
        }
    }

    /// Checked remainder `self % divisor`.
    #[inline]
    pub fn checked_rem(self, divisor: Self) -> Option<Self> {
        self.checked_div_rem(divisor).map(|(_, r)| r)
    }

    /// Convenience wrapper returning [`MathError::Overflow`] on overflow.
    #[inline]
    pub fn try_add(self, rhs: Self) -> Result<Self, MathError> {
        self.checked_add(rhs).ok_or(MathError::Overflow)
    }

    /// Convenience wrapper returning [`MathError::Underflow`] on underflow.
    #[inline]
    pub fn try_sub(self, rhs: Self) -> Result<Self, MathError> {
        self.checked_sub(rhs).ok_or(MathError::Underflow)
    }

    /// Convenience wrapper returning [`MathError::Overflow`] on overflow.
    #[inline]
    pub fn try_mul(self, rhs: Self) -> Result<Self, MathError> {
        self.checked_mul(rhs).ok_or(MathError::Overflow)
    }

    /// Convenience wrapper returning [`MathError::DivisionByZero`] on zero divisor.
    #[inline]
    pub fn try_div(self, divisor: Self) -> Result<Self, MathError> {
        self.checked_div(divisor).ok_or(MathError::DivisionByZero)
    }

    /// Convenience wrapper returning [`MathError`] on zero divisor or overflow.
    #[inline]
    pub fn try_div_ceil(self, divisor: Self) -> Result<Self, MathError> {
        if divisor.is_zero() {
            return Err(MathError::DivisionByZero);
        }
        self.checked_div_ceil(divisor).ok_or(MathError::Overflow)
    }
}

impl U512 {
    /// Zero 512-bit constant.
    pub const ZERO: Self = Self([0; 8]);

    /// Constructs a `U512` from low and high `U256` halves.
    #[inline]
    pub const fn from_lo_hi(lo: U256, hi: U256) -> Self {
        Self([
            lo.0[0], lo.0[1], lo.0[2], lo.0[3], hi.0[0], hi.0[1], hi.0[2], hi.0[3],
        ])
    }

    /// Low 256 bits.
    #[inline]
    pub const fn lo(self) -> U256 {
        U256([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    /// High 256 bits.
    #[inline]
    pub const fn hi(self) -> U256 {
        U256([self.0[4], self.0[5], self.0[6], self.0[7]])
    }

    /// Narrowing conversion to `U256`, returning `None` if high 256 bits are non-zero.
    #[inline]
    pub const fn as_u256(self) -> Option<U256> {
        if self.0[4] != 0 || self.0[5] != 0 || self.0[6] != 0 || self.0[7] != 0 {
            None
        } else {
            Some(self.lo())
        }
    }

    /// Divides a 512-bit dividend by a 256-bit `divisor`, returning `(quotient, remainder)`
    /// when `divisor != 0` and `quotient <= U256::MAX`.
    pub fn checked_div_rem_u256(self, divisor: U256) -> Result<(U256, U256), MathError> {
        if divisor.is_zero() {
            return Err(MathError::DivisionByZero);
        }
        let hi = self.hi();
        let lo = self.lo();
        if hi.is_zero() {
            return lo.checked_div_rem(divisor).ok_or(MathError::DivisionByZero);
        }
        // Quotient fits in U256 (< 2^256) iff hi < divisor.
        if hi >= divisor {
            return Err(MathError::Overflow);
        }

        let mut quotient = U256::ZERO;
        let mut rem = hi;
        let mut i = 256u32;
        while i > 0 {
            i -= 1;
            let carry = (rem.0[3] >> 63) != 0;
            rem = rem.shl_1_with_lsb(lo.bit(i));
            if carry || rem >= divisor {
                rem = rem.wrapping_sub(divisor);
                quotient.set_bit(i);
            }
        }
        Ok((quotient, rem))
    }
}

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let mut i = 4;
        while i > 0 {
            i -= 1;
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U512 {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let mut i = 8;
        while i > 0 {
            i -= 1;
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U512 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "U256(0x{:016x}_{:016x}_{:016x}_{:016x})",
            self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}

impl fmt::Debug for U512 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "U512(0x{:016x}_{:016x}_{:016x}_{:016x}_{:016x}_{:016x}_{:016x}_{:016x})",
            self.0[7], self.0[6], self.0[5], self.0[4], self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}

impl From<u64> for U256 {
    #[inline]
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<u128> for U256 {
    #[inline]
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl TryFrom<U256> for u128 {
    type Error = MathError;

    #[inline]
    fn try_from(value: U256) -> Result<Self, Self::Error> {
        value.as_u128()
    }
}

impl TryFrom<U256> for u64 {
    type Error = MathError;

    #[inline]
    fn try_from(value: U256) -> Result<Self, Self::Error> {
        value.as_u64()
    }
}

/// Computes `floor((a * b) / denominator)` in exact `U256` intermediate arithmetic,
/// returning [`MathError::DivisionByZero`] if `denominator == 0` or [`MathError::Overflow`]
/// if the quotient exceeds `u128::MAX`.
#[inline]
pub fn mul_div_floor(a: u128, b: u128, denominator: u128) -> Result<u128, MathError> {
    if denominator == 0 {
        return Err(MathError::DivisionByZero);
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    if let Some(prod) = a.checked_mul(b) {
        return Ok(prod / denominator);
    }
    let num = U256::from_u128(a).widening_mul(U256::from_u128(b)).lo();
    let q = num.try_div(U256::from_u128(denominator))?;
    q.as_u128()
}

/// Computes `ceil((a * b) / denominator)` in exact `U256` intermediate arithmetic,
/// returning [`MathError::DivisionByZero`] if `denominator == 0` or [`MathError::Overflow`]
/// if the ceiling quotient exceeds `u128::MAX`.
#[inline]
pub fn mul_div_ceil(a: u128, b: u128, denominator: u128) -> Result<u128, MathError> {
    if denominator == 0 {
        return Err(MathError::DivisionByZero);
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    if let Some(prod) = a.checked_mul(b) {
        let q = prod / denominator;
        let r = prod % denominator;
        return if r == 0 {
            Ok(q)
        } else {
            q.checked_add(1).ok_or(MathError::Overflow)
        };
    }
    let num = U256::from_u128(a).widening_mul(U256::from_u128(b)).lo();
    let (q, r) = num
        .checked_div_rem(U256::from_u128(denominator))
        .ok_or(MathError::DivisionByZero)?;
    let res = if r.is_zero() {
        q
    } else {
        q.try_add(U256::ONE)?
    };
    res.as_u128()
}

/// Computes `floor((a * b) / denominator)` for `u64` values using `u128` intermediate math.
#[inline]
pub fn mul_div_floor_u64(a: u64, b: u64, denominator: u64) -> Result<u64, MathError> {
    if denominator == 0 {
        return Err(MathError::DivisionByZero);
    }
    let q = ((a as u128) * (b as u128)) / (denominator as u128);
    u64::try_from(q).map_err(|_| MathError::Overflow)
}

/// Computes `ceil((a * b) / denominator)` for `u64` values using `u128` intermediate math.
#[inline]
pub fn mul_div_ceil_u64(a: u64, b: u64, denominator: u64) -> Result<u64, MathError> {
    if denominator == 0 {
        return Err(MathError::DivisionByZero);
    }
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let prod = (a as u128) * (b as u128);
    let d = denominator as u128;
    let q = prod.div_ceil(d);
    u64::try_from(q).map_err(|_| MathError::Overflow)
}

/// Computes `floor((a * b) / denominator)` for `U256` values using exact `U512` intermediate math.
#[inline]
pub fn mul_div_floor_u256(a: U256, b: U256, denominator: U256) -> Result<U256, MathError> {
    if denominator.is_zero() {
        return Err(MathError::DivisionByZero);
    }
    if a.is_zero() || b.is_zero() {
        return Ok(U256::ZERO);
    }
    let prod = a.widening_mul(b);
    let (q, _) = prod.checked_div_rem_u256(denominator)?;
    Ok(q)
}

/// Computes `ceil((a * b) / denominator)` for `U256` values using exact `U512` intermediate math.
#[inline]
pub fn mul_div_ceil_u256(a: U256, b: U256, denominator: U256) -> Result<U256, MathError> {
    if denominator.is_zero() {
        return Err(MathError::DivisionByZero);
    }
    if a.is_zero() || b.is_zero() {
        return Ok(U256::ZERO);
    }
    let prod = a.widening_mul(b);
    let (q, r) = prod.checked_div_rem_u256(denominator)?;
    if r.is_zero() {
        Ok(q)
    } else {
        q.try_add(U256::ONE)
    }
}

/// Exact integer square root `floor(sqrt(n))` for `u128` (compatible with Solana SBF `rustc < 1.84`).
///
/// Guarantees `r * r <= n < (r + 1) * (r + 1)` for every `n` in `0..=u128::MAX`.
#[inline]
pub fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let bits = 128 - n.leading_zeros();
    let shift = bits.div_ceil(2);
    // When bits == 128, shift == 64; 1u128 << 64 fits in u128 and strictly exceeds floor(sqrt(n)).
    let mut x = 1u128 << shift;
    loop {
        let y = (x + n / x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// Exact integer square root `floor(sqrt(n))` for `U256` using monotone Heron iteration.
///
/// Guarantees `r * r <= n < (r + 1) * (r + 1)` for every `n` in `0..=U256::MAX`.
#[inline]
pub fn isqrt_u256(n: U256) -> U256 {
    if n.0[1] == 0 && n.0[2] == 0 && n.0[3] == 0 && n.0[0] < 2 {
        return n;
    }
    if n.0[2] == 0 && n.0[3] == 0 {
        let low = (n.0[0] as u128) | ((n.0[1] as u128) << 64);
        return U256::from_u128(isqrt_u128(low));
    }

    let bits = n.bits();
    // Since bits <= 256, bits.div_ceil(2) <= 128, so 1 << shift always fits in U256
    // and satisfies x_0^2 >= 2^bits > n.
    let shift = bits.div_ceil(2);
    let mut x = if shift == 128 {
        U256::from_le_limbs([0, 0, 1, 0])
    } else {
        U256::ONE
            .checked_shl(shift)
            .unwrap_or(U256::from_le_limbs([0, 0, 1, 0]))
    };

    loop {
        // Safe: n / x < 2^129 and x <= 2^128, so x + n / x < 2^130 << 2^256.
        let div = n.checked_div(x).unwrap_or(U256::ZERO);
        let sum = x.checked_add(div).unwrap_or(U256::MAX);
        let y = sum.shr(1);
        if y >= x {
            return x;
        }
        x = y;
    }
}
