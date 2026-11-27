//! Granular `PoolState.status` (`u8`) operational bitmask, sovereign-exit gates,
//! and governance transition validators (`SPEC.md` §3.1, §3.2).

use crate::error::ProtocolError;

/// Bit `0` (`0x01`): Disables `Deposit` and `ZapIn`.
pub const DISABLE_DEPOSIT: u8 = 1 << 0;
/// Alias matching `SPEC.md` §3.1 constant name.
pub const STATUS_DISABLE_DEPOSIT: u8 = DISABLE_DEPOSIT;

/// Bit `1` (`0x02`): Disables `Withdraw` and `ZapOut` unless `EMERGENCY_WITHDRAW_ONLY` (`0x08`) is set.
/// Cannot be set by the untimelocked `3/5` Operations & Treasury Multisig.
pub const DISABLE_WITHDRAW: u8 = 1 << 1;
/// Alias matching `SPEC.md` §3.1 constant name.
pub const STATUS_DISABLE_WITHDRAW: u8 = DISABLE_WITHDRAW;

/// Bit `2` (`0x04`): Disables `SwapBaseIn`, `SwapBaseOut`, `ZapIn`, and `ZapOut`.
pub const DISABLE_SWAP: u8 = 1 << 2;
/// Alias matching `SPEC.md` §3.1 constant name.
pub const STATUS_DISABLE_SWAP: u8 = DISABLE_SWAP;

/// Bit `3` (`0x08`): Circuit-breaker override that halts deposits, swaps, zaps, new locks,
/// and compounding LP-burn fee claims while **unconditionally permitting proportional
/// `Withdraw` and `UnlockVestedLp`**, overriding `DISABLE_WITHDRAW` (`bit 1`).
pub const EMERGENCY_WITHDRAW_ONLY: u8 = 1 << 3;
/// Alias matching `SPEC.md` §3.1 constant name.
pub const STATUS_EMERGENCY_WITHDRAW_ONLY: u8 = EMERGENCY_WITHDRAW_ONLY;

/// Valid operational status mask (`0x0F`, bits `0..=3`).
pub const VALID_STATUS_MASK: u8 = 0x0F;

/// Upper reserved status bits (`0xF0`, bits `4..=7`) — must always equal `0`.
pub const RESERVED_STATUS_MASK: u8 = 0xF0;

/// Validated `PoolState.status` bitmask wrapper enforcing `SPEC.md` §3 sovereign-exit invariants.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PoolStatus(u8);

impl PoolStatus {
    /// Normal unrestricted pool status (`0x00`).
    pub const NORMAL: Self = Self(0);

    /// Emergency withdraw-only circuit-breaker status (`0x08`).
    pub const EMERGENCY: Self = Self(EMERGENCY_WITHDRAW_ONLY);

    /// Validates that reserved upper bits `4..=7` (`0xF0`) are zero and returns `PoolStatus`.
    #[inline]
    pub const fn from_raw(bits: u8) -> Result<Self, ProtocolError> {
        if (bits & RESERVED_STATUS_MASK) != 0 {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        Ok(Self(bits))
    }

    /// Wraps raw status bits without rejecting reserved bits (for defensive inspection of untrusted buffers).
    #[inline]
    pub const fn from_raw_unchecked(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the underlying `u8` bitmask.
    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns `true` iff reserved upper bits `4..=7` are all `0`.
    #[inline]
    pub const fn has_valid_bits(self) -> bool {
        (self.0 & RESERVED_STATUS_MASK) == 0
    }

    /// Returns `true` if `EMERGENCY_WITHDRAW_ONLY` (`0x08`) is active.
    #[inline]
    pub const fn is_emergency_withdraw_only(self) -> bool {
        (self.0 & EMERGENCY_WITHDRAW_ONLY) != 0
    }

    // ── Governance Transition Validators (`SPEC.md` §3.2) ────────────────────

    /// Validates a `new_status` transition requested by `AmmConfig.ops_authority` or
    /// `AmmConfig.emergency_pause_authority` (`3/5` Ops Multisig, `0h` timelock).
    ///
    /// Enforces `(new_status & 0xF0) == 0` AND `(new_status & DISABLE_WITHDRAW) == 0` so
    /// untimelocked operational signers can **never** freeze LP withdrawals (`SPEC.md` §3.2).
    #[inline]
    pub const fn validate_ops_transition(new_status: u8) -> Result<Self, ProtocolError> {
        if (new_status & RESERVED_STATUS_MASK) != 0 || (new_status & DISABLE_WITHDRAW) != 0 {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        Ok(Self(new_status))
    }

    /// Validates a `new_status` transition requested by the timelocked `Upgrade Multisig`
    /// (`3/4` Cold Air-Gapped Squads v4, `24–72h` timelock).
    ///
    /// Enforces `(new_status & 0xF0) == 0` AND requires `DISABLE_WITHDRAW` (`0x02`) to be
    /// cleared whenever `EMERGENCY_WITHDRAW_ONLY` (`0x08`) is set (`SPEC.md` §3.2).
    #[inline]
    pub const fn validate_upgrade_authority_transition(
        new_status: u8,
    ) -> Result<Self, ProtocolError> {
        if (new_status & RESERVED_STATUS_MASK) != 0 {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (new_status & EMERGENCY_WITHDRAW_ONLY) != 0 && (new_status & DISABLE_WITHDRAW) != 0 {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        Ok(Self(new_status))
    }

    // ── Instruction Gate Predicates & Checks (`SPEC.md` §3.2 Truth Table) ────

    /// `Deposit`: allowed iff `(s & 0x09) == 0` (`!DISABLE_DEPOSIT && !EMERGENCY_WITHDRAW_ONLY`).
    #[inline]
    pub const fn can_deposit(self) -> bool {
        self.has_valid_bits() && (self.0 & (DISABLE_DEPOSIT | EMERGENCY_WITHDRAW_ONLY)) == 0
    }

    #[inline]
    pub const fn check_deposit(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & (DISABLE_DEPOSIT | EMERGENCY_WITHDRAW_ONLY)) != 0 {
            return Err(ProtocolError::PoolDepositsDisabled);
        }
        Ok(())
    }

    /// `Withdraw`: **Sovereign Exit Invariant** — allowed whenever `(s & 0x08) != 0 || (s & 0x02) == 0`.
    ///
    /// Even if `DISABLE_WITHDRAW` (`0x02`) were set in raw storage alongside `EMERGENCY_WITHDRAW_ONLY`
    /// (`0x08`), `EMERGENCY_WITHDRAW_ONLY` unconditionally overrides `bit 1` so LPs can always exit
    /// proportionally via direct RPC (`cli/emergency-exit`).
    #[inline]
    pub const fn can_withdraw(self) -> bool {
        self.has_valid_bits()
            && ((self.0 & EMERGENCY_WITHDRAW_ONLY) != 0 || (self.0 & DISABLE_WITHDRAW) == 0)
    }

    #[inline]
    pub const fn check_withdraw(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & EMERGENCY_WITHDRAW_ONLY) == 0 && (self.0 & DISABLE_WITHDRAW) != 0 {
            return Err(ProtocolError::PoolWithdrawalsDisabled);
        }
        Ok(())
    }

    /// `SwapBaseIn` / `SwapBaseOut`: allowed iff `(s & 0x0C) == 0` (`!DISABLE_SWAP && !EMERGENCY_WITHDRAW_ONLY`).
    #[inline]
    pub const fn can_swap(self) -> bool {
        self.has_valid_bits() && (self.0 & (DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) == 0
    }

    #[inline]
    pub const fn check_swap(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & (DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) != 0 {
            return Err(ProtocolError::PoolSwapsDisabled);
        }
        Ok(())
    }

    /// `ZapIn`: allowed iff `(s & 0x0D) == 0` (requires both deposits and internal virtual swap enabled).
    #[inline]
    pub const fn can_zap_in(self) -> bool {
        self.has_valid_bits()
            && (self.0 & (DISABLE_DEPOSIT | DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) == 0
    }

    #[inline]
    pub const fn check_zap_in(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & (DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) != 0 {
            return Err(ProtocolError::PoolSwapsDisabled);
        }
        if (self.0 & DISABLE_DEPOSIT) != 0 {
            return Err(ProtocolError::PoolDepositsDisabled);
        }
        Ok(())
    }

    /// `ZapOut`: allowed iff `(s & 0x0E) == 0` (disabled in Emergency Mode; users exit via two-token `Withdraw`).
    #[inline]
    pub const fn can_zap_out(self) -> bool {
        self.has_valid_bits()
            && (self.0 & (DISABLE_WITHDRAW | DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) == 0
    }

    #[inline]
    pub const fn check_zap_out(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & (DISABLE_SWAP | EMERGENCY_WITHDRAW_ONLY)) != 0 {
            return Err(ProtocolError::PoolSwapsDisabled);
        }
        if (self.0 & DISABLE_WITHDRAW) != 0 {
            return Err(ProtocolError::PoolWithdrawalsDisabled);
        }
        Ok(())
    }

    /// `LockLp`: allowed iff `(s & 0x08) == 0` (disallowed during active emergency mode).
    #[inline]
    pub const fn can_lock_lp(self) -> bool {
        self.has_valid_bits() && (self.0 & EMERGENCY_WITHDRAW_ONLY) == 0
    }

    #[inline]
    pub const fn check_lock_lp(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & EMERGENCY_WITHDRAW_ONLY) != 0 {
            return Err(ProtocolError::PoolEmergencyModeActive);
        }
        Ok(())
    }

    /// `ClaimLockedFee` (compounding LP-burn gate per `SPEC.md` §3.1 & §3.2):
    /// Permitted across `DISABLE_DEPOSIT` (`0x01`), `DISABLE_WITHDRAW` (`0x02`), and `DISABLE_SWAP`
    /// (`0x04`), while compounding LP-burn claims pause under `EMERGENCY_WITHDRAW_ONLY` (`0x08`)
    /// to preserve pure proportional `Withdraw` exit math (`PoolEmergencyModeActive` `6016`).
    ///
    /// For separated non-compounding (`QuoteOnly`) fee-growth checkpoint claims that do **not**
    /// burn LP shares (`burns_lp_shares == false`), see [`Self::can_claim_locked_fee_with_mode`].
    #[inline]
    pub const fn can_claim_locked_fee(self) -> bool {
        self.has_valid_bits() && (self.0 & EMERGENCY_WITHDRAW_ONLY) == 0
    }

    #[inline]
    pub const fn check_claim_locked_fee(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if (self.0 & EMERGENCY_WITHDRAW_ONLY) != 0 {
            return Err(ProtocolError::PoolEmergencyModeActive);
        }
        Ok(())
    }

    /// Mode-aware `ClaimLockedFee` sovereign check (`SPEC.md` §3.1 & §5.9):
    /// - When `burns_lp_shares == true` (compounding pool burning excess LP shares), enforces
    ///   `(s & 0x08) == 0` (`PoolEmergencyModeActive` `6016`).
    /// - When `burns_lp_shares == false` (`QuoteOnly` checkpointed fee claim with zero LP burn),
    ///   accrued fee claims remain permitted even under `EMERGENCY_WITHDRAW_ONLY` (`0x08`).
    #[inline]
    pub const fn can_claim_locked_fee_with_mode(self, burns_lp_shares: bool) -> bool {
        if !self.has_valid_bits() {
            return false;
        }
        if burns_lp_shares {
            (self.0 & EMERGENCY_WITHDRAW_ONLY) == 0
        } else {
            true
        }
    }

    #[inline]
    pub const fn check_claim_locked_fee_with_mode(
        self,
        burns_lp_shares: bool,
    ) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        if burns_lp_shares && (self.0 & EMERGENCY_WITHDRAW_ONLY) != 0 {
            return Err(ProtocolError::PoolEmergencyModeActive);
        }
        Ok(())
    }

    /// `UnlockVestedLp`: **Unconditional Sovereign Exit** — matured vested LP principal may
    /// always unlock to `vesting_beneficiary` regardless of `DISABLE_WITHDRAW` or `EMERGENCY_WITHDRAW_ONLY`.
    #[inline]
    pub const fn can_unlock_vested_lp(self) -> bool {
        self.has_valid_bits()
    }

    #[inline]
    pub const fn check_unlock_vested_lp(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        Ok(())
    }

    /// `CollectExcessLamports`: **Unconditional** — dynamic `Rent` floor sweep never touches token reserves.
    #[inline]
    pub const fn can_collect_excess_lamports(self) -> bool {
        self.has_valid_bits()
    }

    #[inline]
    pub const fn check_collect_excess_lamports(self) -> Result<(), ProtocolError> {
        if !self.has_valid_bits() {
            return Err(ProtocolError::InvalidPoolStatusBits);
        }
        Ok(())
    }
}
