//! Feature-gated (`idl-build`) Shank-compatible IDL specification tables and compile-time
//! ABI invariants for `programs/lp-escrow` (`TRE-29`).
//!
//! Consumed by `scripts/generate-sdk.mjs` (a deterministic Shank-compatible IDL & Codama
//! generator cross-checked against compiled `crates/amm-abi` — not `shank-cli` proc-macro
//! extraction) and verified by `crates/amm-client/tests/idl_abi_parity.rs`.
//! Never compiled into default SBF builds (`cargo-build-sbf`), preserving `#![no_std]`,
//! `rust-version = "1.79"`, and zero proc-macro/external dependencies.

use amm_abi::{
    ClaimLockedFeeIx, CollectExcessLamportsIx, ExcessLamportsSweptEvent, FeeClaimEvent, LockLpIx,
    LpEscrowState, LpLockEvent, ProtocolError, UnlockVestedLpIx, IX_CLAIM_LOCKED_FEE,
    IX_COLLECT_EXCESS_LAMPORTS, IX_LOCK_LP, IX_UNLOCK_VESTED_LP,
};

/// Canonical Base58 address of `programs/lp-escrow`.
pub const PROGRAM_ADDRESS: &str = "uxoYS2qKTfguztsasvcLZErPtytdAm89moeG87MFZvH";

/// Shank-compatible account metadata descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankAccountMeta {
    pub index: u8,
    pub name: &'static str,
    pub is_mut: bool,
    pub is_signer: bool,
    pub is_optional_signer: bool,
    pub is_optional: bool,
    pub desc: &'static str,
}

/// Shank-compatible field descriptor for instruction payloads, account state, and events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankFieldSpec {
    pub name: &'static str,
    pub ty: &'static str,
    pub default_zero_bytes: usize,
    pub docs: &'static str,
}

/// Shank-compatible instruction descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankInstructionSpec {
    pub name: &'static str,
    pub discriminant: u8,
    pub payload_len: usize,
    pub accounts: &'static [ShankAccountMeta],
    pub args: &'static [ShankFieldSpec],
    pub docs: &'static str,
}

/// Shank-compatible account state descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankAccountSpec {
    pub name: &'static str,
    pub discriminator: [u8; 8],
    pub size: usize,
    pub fields: &'static [ShankFieldSpec],
    pub docs: &'static str,
}

/// Shank-compatible error descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShankErrorSpec {
    pub code: u32,
    pub name: &'static str,
    pub msg: &'static str,
}

/// Shank-annotated instruction enum matching `programs/lp-escrow` entrypoint (`0x07..=0x0A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LpEscrowShankInstruction {
    /// #[account(0, writable, signer, name="locker")]
    /// #[account(1, name="pool_state")]
    /// #[account(2, writable, name="lp_escrow")]
    /// #[account(3, writable, signer, name="fee_key_mint")]
    /// #[account(4, writable, name="fee_key_token_account")]
    /// #[account(5, writable, name="user_lp_token")]
    /// #[account(6, writable, name="escrow_lp_vault")]
    /// #[account(7, name="lp_mint")]
    /// #[account(8, name="lp_token_program")]
    /// #[account(9, name="nft_token_program")]
    /// #[account(10, name="system_program")]
    /// #[account(11, name="event_authority")]
    /// #[account(12, name="program")]
    LockLp(LockLpIx),
    ClaimLockedFee(ClaimLockedFeeIx),
    UnlockVestedLp(UnlockVestedLpIx),
    CollectExcessLamports(CollectExcessLamportsIx),
}

// Compile-time invariants locking `idl.rs` to `crates/amm-abi`.
const _: () = assert!(LockLpIx::LEN == 64);
const _: () = assert!(ClaimLockedFeeIx::LEN == 16);
const _: () = assert!(UnlockVestedLpIx::LEN == 16);
const _: () = assert!(CollectExcessLamportsIx::LEN == 8);
const _: () = assert!(LpEscrowState::LEN == 256);
const _: () = assert!(LpLockEvent::PAYLOAD_LEN == 192);
const _: () = assert!(FeeClaimEvent::PAYLOAD_LEN == 176);
const _: () = assert!(ExcessLamportsSweptEvent::PAYLOAD_LEN == 136);

pub const INSTRUCTION_SPECS: &[ShankInstructionSpec] = &[
    ShankInstructionSpec {
        name: "lockLp",
        discriminant: IX_LOCK_LP,
        payload_len: LockLpIx::LEN,
        accounts: &[
            ShankAccountMeta {
                index: 0,
                name: "locker",
                is_mut: true,
                is_signer: true,
                is_optional_signer: false,
                is_optional: false,
                desc: "LP owner and rent payer",
            },
            ShankAccountMeta {
                index: 1,
                name: "poolState",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Target PoolState account",
            },
            ShankAccountMeta {
                index: 2,
                name: "lpEscrow",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "New LpEscrowState PDA",
            },
            ShankAccountMeta {
                index: 3,
                name: "feeKeyMint",
                is_mut: true,
                is_signer: true,
                is_optional_signer: false,
                is_optional: false,
                desc: "Fresh 1-of-1 Fee Key NFT mint signer",
            },
            ShankAccountMeta {
                index: 4,
                name: "feeKeyTokenAccount",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Locker Fee Key NFT destination token account",
            },
            ShankAccountMeta {
                index: 5,
                name: "userLpToken",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Locker LP source account",
            },
            ShankAccountMeta {
                index: 6,
                name: "escrowLpVault",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Escrow LP vault PDA (ImmutableOwner)",
            },
            ShankAccountMeta {
                index: 7,
                name: "lpMint",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool LP mint",
            },
            ShankAccountMeta {
                index: 8,
                name: "lpTokenProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "LP token program (SPL Token)",
            },
            ShankAccountMeta {
                index: 9,
                name: "nftTokenProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Fee Key NFT token program",
            },
            ShankAccountMeta {
                index: 10,
                name: "systemProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Solana System Program",
            },
            ShankAccountMeta {
                index: 11,
                name: "eventAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow Self-CPI event authority PDA",
            },
            ShankAccountMeta {
                index: 12,
                name: "program",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow program ID",
            },
        ],
        args: &[
            ShankFieldSpec {
                name: "lockMode",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "0 = Permanent, 1 = CliffLinearVesting",
            },
            ShankFieldSpec {
                name: "padding",
                ty: "[u8; 6]",
                default_zero_bytes: 6,
                docs: "Explicit zero alignment padding",
            },
            ShankFieldSpec {
                name: "lpAmount",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "LP principal shares to lock",
            },
            ShankFieldSpec {
                name: "cliffTimestamp",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Unix timestamp of vesting cliff",
            },
            ShankFieldSpec {
                name: "endTimestamp",
                ty: "i64",
                default_zero_bytes: 0,
                docs: "Unix timestamp of full vesting",
            },
            ShankFieldSpec {
                name: "vestingBeneficiary",
                ty: "pubkey",
                default_zero_bytes: 0,
                docs: "Principal beneficiary pubkey",
            },
        ],
        docs: "Lock LP tokens in escrow and mint a transferable 1-of-1 Fee Key NFT",
    },
    ShankInstructionSpec {
        name: "claimLockedFee",
        discriminant: IX_CLAIM_LOCKED_FEE,
        payload_len: ClaimLockedFeeIx::LEN,
        accounts: &[
            ShankAccountMeta {
                index: 0,
                name: "feeKeyHolder",
                is_mut: false,
                is_signer: true,
                is_optional_signer: false,
                is_optional: false,
                desc: "Current Fee Key NFT holder signer",
            },
            ShankAccountMeta {
                index: 1,
                name: "feeKeyTokenAccount",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Fee Key NFT token account (amount == 1)",
            },
            ShankAccountMeta {
                index: 2,
                name: "poolAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool authority PDA",
            },
            ShankAccountMeta {
                index: 3,
                name: "poolState",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "PoolState account",
            },
            ShankAccountMeta {
                index: 4,
                name: "lpEscrow",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "LpEscrowState PDA",
            },
            ShankAccountMeta {
                index: 5,
                name: "escrowLpVault",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Escrow LP vault PDA",
            },
            ShankAccountMeta {
                index: 6,
                name: "lpMint",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool LP mint",
            },
            ShankAccountMeta {
                index: 7,
                name: "recipientToken0",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Fee recipient token_0 account",
            },
            ShankAccountMeta {
                index: 8,
                name: "recipientToken1",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Fee recipient token_1 account",
            },
            ShankAccountMeta {
                index: 9,
                name: "token0Vault",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool token_0 vault",
            },
            ShankAccountMeta {
                index: 10,
                name: "token1Vault",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool token_1 vault",
            },
            ShankAccountMeta {
                index: 11,
                name: "token0Mint",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Token_0 mint",
            },
            ShankAccountMeta {
                index: 12,
                name: "token1Mint",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Token_1 mint",
            },
            ShankAccountMeta {
                index: 13,
                name: "token0Program",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Token_0 program",
            },
            ShankAccountMeta {
                index: 14,
                name: "token1Program",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Token_1 program",
            },
            ShankAccountMeta {
                index: 15,
                name: "lpTokenProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Legacy SPL Token program",
            },
            ShankAccountMeta {
                index: 16,
                name: "eventAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "universal-amm Self-CPI event authority PDA",
            },
            ShankAccountMeta {
                index: 17,
                name: "universalAmmProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "universal-amm program ID",
            },
        ],
        args: &[
            ShankFieldSpec {
                name: "hook0AccountsLen",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Trailing TransferHook extra accounts for token_0",
            },
            ShankFieldSpec {
                name: "hook1AccountsLen",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Trailing TransferHook extra accounts for token_1",
            },
            ShankFieldSpec {
                name: "padding",
                ty: "[u8; 5]",
                default_zero_bytes: 5,
                docs: "Explicit zero alignment padding",
            },
            ShankFieldSpec {
                name: "maxLpFeeShares",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Maximum LP fee shares to burn/claim",
            },
        ],
        docs: "Claim accrued locked LP swap fees as current Fee Key NFT holder",
    },
    ShankInstructionSpec {
        name: "unlockVestedLp",
        discriminant: IX_UNLOCK_VESTED_LP,
        payload_len: UnlockVestedLpIx::LEN,
        accounts: &[
            ShankAccountMeta {
                index: 0,
                name: "vestingBeneficiary",
                is_mut: false,
                is_signer: true,
                is_optional_signer: false,
                is_optional: false,
                desc: "Vesting beneficiary signer",
            },
            ShankAccountMeta {
                index: 1,
                name: "poolState",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "PoolState account",
            },
            ShankAccountMeta {
                index: 2,
                name: "lpEscrow",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "LpEscrowState PDA",
            },
            ShankAccountMeta {
                index: 3,
                name: "escrowLpVault",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Escrow LP vault PDA",
            },
            ShankAccountMeta {
                index: 4,
                name: "beneficiaryLpToken",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Beneficiary LP destination account",
            },
            ShankAccountMeta {
                index: 5,
                name: "lpMint",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool LP mint",
            },
            ShankAccountMeta {
                index: 6,
                name: "lpTokenProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "LP token program",
            },
            ShankAccountMeta {
                index: 7,
                name: "eventAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow Self-CPI event authority PDA",
            },
            ShankAccountMeta {
                index: 8,
                name: "program",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow program ID",
            },
        ],
        args: &[
            ShankFieldSpec {
                name: "padding",
                ty: "[u8; 7]",
                default_zero_bytes: 7,
                docs: "Explicit zero alignment padding",
            },
            ShankFieldSpec {
                name: "maxUnlockLp",
                ty: "u64",
                default_zero_bytes: 0,
                docs: "Maximum matured LP shares to unlock",
            },
        ],
        docs: "Unlock matured cliff/linear vested LP principal unconditionally",
    },
    ShankInstructionSpec {
        name: "collectExcessLamports",
        discriminant: IX_COLLECT_EXCESS_LAMPORTS,
        payload_len: CollectExcessLamportsIx::LEN,
        accounts: &[
            ShankAccountMeta {
                index: 0,
                name: "opsAuthority",
                is_mut: false,
                is_signer: true,
                is_optional_signer: false,
                is_optional: false,
                desc: "AmmConfig ops_authority signer",
            },
            ShankAccountMeta {
                index: 1,
                name: "ammConfig",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "AmmConfig PDA",
            },
            ShankAccountMeta {
                index: 2,
                name: "recipient",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "amm_config.fund_fee_recipient treasury account",
            },
            ShankAccountMeta {
                index: 3,
                name: "poolState",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Associated PoolState account",
            },
            ShankAccountMeta {
                index: 4,
                name: "poolAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Pool authority PDA",
            },
            ShankAccountMeta {
                index: 5,
                name: "targetAccount",
                is_mut: true,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Target LpEscrowState PDA",
            },
            ShankAccountMeta {
                index: 6,
                name: "tokenProgram",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "Unused token program slot",
            },
            ShankAccountMeta {
                index: 7,
                name: "eventAuthority",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow Self-CPI event authority PDA",
            },
            ShankAccountMeta {
                index: 8,
                name: "program",
                is_mut: false,
                is_signer: false,
                is_optional_signer: false,
                is_optional: false,
                desc: "lp-escrow program ID",
            },
        ],
        args: &[
            ShankFieldSpec {
                name: "accountShape",
                ty: "u8",
                default_zero_bytes: 0,
                docs: "Must equal 0 (ProgramState)",
            },
            ShankFieldSpec {
                name: "padding",
                ty: "[u8; 6]",
                default_zero_bytes: 6,
                docs: "Explicit zero alignment padding",
            },
        ],
        docs: "Shape 0 SIMD-0437 dynamic Rent excess lamports sweep on LpEscrowState",
    },
];

pub const ACCOUNT_SPECS: &[ShankAccountSpec] = &[ShankAccountSpec {
    name: "LpEscrowState",
    discriminator: LpEscrowState::DISCRIMINATOR,
    size: LpEscrowState::LEN,
    fields: &[
        ShankFieldSpec {
            name: "discriminator",
            ty: "[u8; 8]",
            default_zero_bytes: 0,
            docs: "sha256('account:LpEscrowState')[0..8]",
        },
        ShankFieldSpec {
            name: "poolState",
            ty: "pubkey",
            default_zero_bytes: 0,
            docs: "Bound PoolState pubkey",
        },
        ShankFieldSpec {
            name: "feeKeyMint",
            ty: "pubkey",
            default_zero_bytes: 0,
            docs: "1-of-1 Fee Key NFT mint",
        },
        ShankFieldSpec {
            name: "escrowLpVault",
            ty: "pubkey",
            default_zero_bytes: 0,
            docs: "Escrow LP vault PDA",
        },
        ShankFieldSpec {
            name: "vestingBeneficiary",
            ty: "pubkey",
            default_zero_bytes: 0,
            docs: "Principal beneficiary pubkey",
        },
        ShankFieldSpec {
            name: "lockMode",
            ty: "u8",
            default_zero_bytes: 0,
            docs: "0 = Permanent, 1 = CliffLinearVesting",
        },
        ShankFieldSpec {
            name: "bump",
            ty: "u8",
            default_zero_bytes: 0,
            docs: "LpEscrowState PDA bump",
        },
        ShankFieldSpec {
            name: "vaultBump",
            ty: "u8",
            default_zero_bytes: 0,
            docs: "Escrow LP vault PDA bump",
        },
        ShankFieldSpec {
            name: "version",
            ty: "u8",
            default_zero_bytes: 0,
            docs: "Schema version (1)",
        },
        ShankFieldSpec {
            name: "flags",
            ty: "u32",
            default_zero_bytes: 0,
            docs: "Bit 0 = BothTokens pending fees layout",
        },
        ShankFieldSpec {
            name: "initialLockedLp",
            ty: "u64",
            default_zero_bytes: 0,
            docs: "Initial locked LP shares",
        },
        ShankFieldSpec {
            name: "currentLockedLp",
            ty: "u64",
            default_zero_bytes: 0,
            docs: "Current remaining locked LP shares",
        },
        ShankFieldSpec {
            name: "unlockedVestedLp",
            ty: "u64",
            default_zero_bytes: 0,
            docs: "Cumulative unlocked LP shares",
        },
        ShankFieldSpec {
            name: "startTimestamp",
            ty: "i64",
            default_zero_bytes: 0,
            docs: "Lock start timestamp",
        },
        ShankFieldSpec {
            name: "cliffTimestamp",
            ty: "i64",
            default_zero_bytes: 0,
            docs: "Vesting cliff timestamp",
        },
        ShankFieldSpec {
            name: "endTimestamp",
            ty: "i64",
            default_zero_bytes: 0,
            docs: "Vesting end timestamp",
        },
        ShankFieldSpec {
            name: "lockedSqrtKPrincipal",
            ty: "u128",
            default_zero_bytes: 0,
            docs: "Locked sqrt(k) principal floor or packed BothTokens pending fees",
        },
        ShankFieldSpec {
            name: "feeGrowthCheckpoint0X64",
            ty: "u128",
            default_zero_bytes: 0,
            docs: "Q64.64 fee growth checkpoint token_0",
        },
        ShankFieldSpec {
            name: "feeGrowthCheckpoint1X64",
            ty: "u128",
            default_zero_bytes: 0,
            docs: "Q64.64 fee growth checkpoint token_1",
        },
        ShankFieldSpec {
            name: "claimedFeesToken0",
            ty: "u64",
            default_zero_bytes: 0,
            docs: "Cumulative claimed token_0 fees",
        },
        ShankFieldSpec {
            name: "claimedFeesToken1",
            ty: "u64",
            default_zero_bytes: 0,
            docs: "Cumulative claimed token_1 fees",
        },
    ],
    docs: "256-byte zero-copy Lock & Earn LpEscrowState PDA",
}];

/// Returns all 53 canonical `ProtocolError` specs from `crates/amm-abi`.
pub fn error_specs() -> [ShankErrorSpec; ProtocolError::COUNT] {
    let mut out = [ShankErrorSpec {
        code: 0,
        name: "",
        msg: "",
    }; ProtocolError::COUNT];
    let mut i = 0;
    while i < ProtocolError::COUNT {
        let err = ProtocolError::ALL[i];
        out[i] = ShankErrorSpec {
            code: err.code(),
            name: err.name(),
            msg: err.name(),
        };
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shank_idl_specs_cover_all_lp_escrow_instructions() {
        assert_eq!(INSTRUCTION_SPECS.len(), 4);
        assert_eq!(ACCOUNT_SPECS.len(), 1);
        assert_eq!(error_specs().len(), 53);
    }
}
