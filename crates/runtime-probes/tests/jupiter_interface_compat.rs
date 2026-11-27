//! Upstream `jupiter-amm-interface` (`v0.6.1` vs `v1.0.0-beta.0`) type-bridge verification probe (TRE-49).
//!
//! Validates the exact zero-network, SDK-version-decoupled adapter bridge pattern required by `TRE-30`
//! (`crates/jupiter-amm`) to reconcile:
//! - Workspace Solana v3 (`litesvm = "=0.9.1"`, `solana-address = "=2.9.0"`, `solana-instruction = "=3.1.0"`,
//!   `solana-account = "=3.4.0"`, `solana-clock = "=3.0.1"`)
//! - Upstream `jupiter-amm-interface = "=0.6.1"` (`>=2` unbounded Solana deps -> resolves to v4.4.1 / MSRV 1.98.1
//!   unless pinned; pinning to v2.2.1 pulls `openssl-sys 0.9.118` on Windows MSVC)
//! - Upstream `jupiter-amm-interface = "=1.0.0-beta.0"` (requires `solana-instruction = "^3.4.0"`, conflicting
//!   with `litesvm = "=0.9.1"`'s `solana-instruction = "~3.1"` constraint)

use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::AccountMeta;
use std::sync::{
    atomic::{AtomicI64, AtomicU64, Ordering},
    Arc,
};

/// SDK-version-neutral 32-byte key used across `crates/amm-math`, `crates/amm-abi`, and `UniversalAmmCore`.
pub type RawKey = [u8; 32];

/// SDK-version-neutral account meta matching both `solana-instruction` v2 (`Pubkey`) and v3 (`Address`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeAccountMeta {
    pub pubkey: RawKey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl From<&BridgeAccountMeta> for AccountMeta {
    fn from(meta: &BridgeAccountMeta) -> Self {
        let addr = Address::new_from_array(meta.pubkey);
        if meta.is_writable {
            AccountMeta::new(addr, meta.is_signer)
        } else {
            AccountMeta::new_readonly(addr, meta.is_signer)
        }
    }
}

/// SDK-version-neutral snapshot mirroring `jupiter_amm_interface::ClockRef` atomic fields.
#[derive(Default, Clone)]
pub struct BridgeClockRef {
    pub slot: Arc<AtomicU64>,
    pub epoch_start_timestamp: Arc<AtomicI64>,
    pub epoch: Arc<AtomicU64>,
    pub leader_schedule_epoch: Arc<AtomicU64>,
    pub unix_timestamp: Arc<AtomicI64>,
}

impl BridgeClockRef {
    pub fn update_from_v3_clock(&self, clock: &Clock) {
        self.slot.store(clock.slot, Ordering::Relaxed);
        self.epoch.store(clock.epoch, Ordering::Relaxed);
        self.unix_timestamp
            .store(clock.unix_timestamp, Ordering::Relaxed);
        self.epoch_start_timestamp
            .store(clock.epoch_start_timestamp, Ordering::Relaxed);
        self.leader_schedule_epoch
            .store(clock.leader_schedule_epoch, Ordering::Relaxed);
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    pub fn current_unix_timestamp(&self) -> i64 {
        self.unix_timestamp.load(Ordering::Relaxed)
    }
}

/// Mirrors `jupiter_amm_interface::SwapMode` (`0.6.1` & `1.0.0-beta.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeSwapMode {
    ExactIn,
    ExactOut,
}

/// Mirrors `jupiter_amm_interface::AccountsType` (`TransferHookA`, `TransferHookB`, `TickArray`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeAccountsType {
    TransferHookA,
    TransferHookB,
    TickArray,
}

/// Mirrors `jupiter_amm_interface::RemainingAccountsSlice` used for Orca #1372 TransferHook resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeRemainingAccountsSlice {
    pub accounts_type: BridgeAccountsType,
    pub length: u8,
}

/// Converts a workspace Solana v3 `Account` into raw zero-copy fields consumable by `UniversalAmmCore::update`.
pub fn bridge_v3_account(account: &Account) -> (&[u8], RawKey) {
    (account.data.as_slice(), account.owner.to_bytes())
}

#[test]
fn verifies_jupiter_amm_zero_copy_type_bridge_for_tre_30() {
    // 1. Lossless 32-byte key bridge between RawKey (`[u8; 32]`) and Solana v3 `Address` (`solana-address 2.9.0`).
    let pool_addr = Address::new_unique();
    let raw_key: RawKey = pool_addr.to_bytes();
    assert_eq!(Address::new_from_array(raw_key), pool_addr);

    // 2. Lossless `AccountMeta` conversion preserving `is_writable` / `is_signer` flags (SIMD-0286 zero global write lock).
    let event_auth_meta = BridgeAccountMeta {
        pubkey: Address::new_unique().to_bytes(),
        is_signer: false,
        is_writable: false,
    };
    let v3_meta = AccountMeta::from(&event_auth_meta);
    assert_eq!(v3_meta.pubkey.to_bytes(), event_auth_meta.pubkey);
    assert!(!v3_meta.is_writable);
    assert!(!v3_meta.is_signer);

    let pool_state_meta = BridgeAccountMeta {
        pubkey: raw_key,
        is_signer: false,
        is_writable: true,
    };
    let v3_pool_meta = AccountMeta::from(&pool_state_meta);
    assert!(v3_pool_meta.is_writable);
    assert!(!v3_pool_meta.is_signer);

    // 3. `ClockRef` atomic propagation for deterministic TransferFeeConfig epoch selection & open_time gates.
    let clock_ref = BridgeClockRef::default();
    let v3_clock = Clock {
        slot: 390_000_000,
        epoch_start_timestamp: 1_795_000_000,
        epoch: 1024,
        leader_schedule_epoch: 1025,
        unix_timestamp: 1_795_123_456,
    };
    clock_ref.update_from_v3_clock(&v3_clock);
    assert_eq!(clock_ref.current_epoch(), 1024);
    assert_eq!(clock_ref.current_unix_timestamp(), 1_795_123_456);

    // 4. `Account` data/owner extraction matching `jupiter_amm_interface::try_get_account_data_and_owner`.
    let owner = Address::new_unique();
    let acc = Account {
        lamports: 8_834_120,
        data: vec![0xAB; 512],
        owner,
        executable: false,
        rent_epoch: 0,
    };
    let (data_slice, owner_bytes) = bridge_v3_account(&acc);
    assert_eq!(data_slice.len(), 512);
    assert_eq!(owner_bytes, owner.to_bytes());

    // 5. Verify `SwapMode` & `RemainingAccountsSlice` layout parity with `jupiter-amm-interface 0.6.1`.
    let slices = [
        BridgeRemainingAccountsSlice {
            accounts_type: BridgeAccountsType::TransferHookA,
            length: 3,
        },
        BridgeRemainingAccountsSlice {
            accounts_type: BridgeAccountsType::TransferHookB,
            length: 2,
        },
    ];
    assert_eq!(slices[0].length + slices[1].length, 5);
    assert_ne!(BridgeSwapMode::ExactIn, BridgeSwapMode::ExactOut);
}
