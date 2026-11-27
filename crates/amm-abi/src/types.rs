//! Cross-target `align(8)` 128-bit little-endian integer wrappers (`U128Le`, `I128Le`)
//! and 32-byte public key aliases (`PubkeyBytes`).
//!
//! On Solana SBF (`sbpf`), `core::mem::align_of::<u128>() == 8`, whereas on 64-bit
//! host architectures (`x86_64`, `aarch64`), `core::mem::align_of::<u128>() == 16`.
//! Wrapping `[u64; 2]` (`[lo_le, hi_le]`) in `#[repr(transparent)]` guarantees an
//! identical `16`-byte size, `8`-byte alignment, and zero implicit compiler padding
//! across every SBF and host compilation target (`SPEC.md` §2.1).

use core::cmp::Ordering;
use core::fmt;

/// Raw 32-byte Solana address / public key representation (`align(1)`).
pub type PubkeyBytes = [u8; 32];

/// All-zero 32-byte public key (`Pubkey::default()` / `system_program::ID`).
pub const ZERO_PUBKEY: PubkeyBytes = [0u8; 32];

/// Cross-target `align(8)` unsigned 128-bit little-endian integer stored as `[lo, hi]`.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct U128Le(pub [u64; 2]);

const _: () = assert!(core::mem::size_of::<U128Le>() == 16);
const _: () = assert!(core::mem::align_of::<U128Le>() == 8);

impl U128Le {
    /// Zero constant (`0u128`).
    pub const ZERO: Self = Self([0, 0]);

    /// Maximum representable constant (`u128::MAX`).
    pub const MAX: Self = Self([u64::MAX, u64::MAX]);

    /// Fixed-point `Q64 = 1u128 << 64` (`[0, 1]` in little-endian `[lo, hi]` words).
    pub const Q64: Self = Self::from_u128(1u128 << 64);

    /// Constructs `U128Le` losslessly from a native `u128`.
    #[inline]
    pub const fn from_u128(value: u128) -> Self {
        let lo = (value as u64).to_le();
        let hi = ((value >> 64) as u64).to_le();
        Self([lo, hi])
    }

    /// Losslessly converts `U128Le` back to a native `u128`.
    #[inline]
    pub const fn to_u128(self) -> u128 {
        let lo = u64::from_le(self.0[0]) as u128;
        let hi = u64::from_le(self.0[1]) as u128;
        lo | (hi << 64)
    }

    /// Constructs `U128Le` from raw little-endian `[u8; 16]`.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self::from_u128(u128::from_le_bytes(bytes))
    }

    /// Encodes `U128Le` to raw little-endian `[u8; 16]`.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.to_u128().to_le_bytes()
    }

    /// Returns the underlying `[lo, hi]` words in native `u64` order.
    #[inline]
    pub const fn to_words(self) -> [u64; 2] {
        [u64::from_le(self.0[0]), u64::from_le(self.0[1])]
    }

    /// Returns `true` if the stored value equals `0`.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0
    }
}

impl From<u128> for U128Le {
    #[inline]
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl From<U128Le> for u128 {
    #[inline]
    fn from(value: U128Le) -> Self {
        value.to_u128()
    }
}

impl PartialOrd for U128Le {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U128Le {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_u128().cmp(&other.to_u128())
    }
}

impl fmt::Debug for U128Le {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U128Le({})", self.to_u128())
    }
}

impl fmt::Display for U128Le {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_u128(), f)
    }
}

/// Cross-target `align(8)` signed two's-complement 128-bit little-endian integer stored as `[lo, hi]`.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct I128Le(pub [u64; 2]);

const _: () = assert!(core::mem::size_of::<I128Le>() == 16);
const _: () = assert!(core::mem::align_of::<I128Le>() == 8);

impl I128Le {
    /// Zero constant (`0i128`).
    pub const ZERO: Self = Self([0, 0]);

    /// Minimum representable constant (`i128::MIN`).
    pub const MIN: Self = Self::from_i128(i128::MIN);

    /// Maximum representable constant (`i128::MAX`).
    pub const MAX: Self = Self::from_i128(i128::MAX);

    /// Constructs `I128Le` losslessly from a native two's-complement `i128`.
    #[inline]
    pub const fn from_i128(value: i128) -> Self {
        let bits = value as u128;
        let lo = (bits as u64).to_le();
        let hi = ((bits >> 64) as u64).to_le();
        Self([lo, hi])
    }

    /// Losslessly converts `I128Le` back to a native two's-complement `i128`.
    #[inline]
    pub const fn to_i128(self) -> i128 {
        let lo = u64::from_le(self.0[0]) as u128;
        let hi = u64::from_le(self.0[1]) as u128;
        (lo | (hi << 64)) as i128
    }

    /// Constructs `I128Le` from raw two's-complement little-endian `[u8; 16]`.
    #[inline]
    pub const fn from_le_bytes(bytes: [u8; 16]) -> Self {
        Self::from_i128(i128::from_le_bytes(bytes))
    }

    /// Encodes `I128Le` to raw two's-complement little-endian `[u8; 16]`.
    #[inline]
    pub const fn to_le_bytes(self) -> [u8; 16] {
        self.to_i128().to_le_bytes()
    }

    /// Returns the underlying `[lo, hi]` words in native `u64` order.
    #[inline]
    pub const fn to_words(self) -> [u64; 2] {
        [u64::from_le(self.0[0]), u64::from_le(self.0[1])]
    }

    /// Returns `true` if the stored value equals `0`.
    #[inline]
    pub const fn is_zero(self) -> bool {
        self.0[0] == 0 && self.0[1] == 0
    }
}

impl From<i128> for I128Le {
    #[inline]
    fn from(value: i128) -> Self {
        Self::from_i128(value)
    }
}

impl From<I128Le> for i128 {
    #[inline]
    fn from(value: I128Le) -> Self {
        value.to_i128()
    }
}

impl PartialOrd for I128Le {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for I128Le {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_i128().cmp(&other.to_i128())
    }
}

impl fmt::Debug for I128Le {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "I128Le({})", self.to_i128())
    }
}

impl fmt::Display for I128Le {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_i128(), f)
    }
}
