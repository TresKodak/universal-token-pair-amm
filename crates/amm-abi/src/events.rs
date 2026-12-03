//! Self-CPI (`emit_cpi!`) binary event wire envelope, 8-byte discriminators, anti-spoofing
//! entrypoint guard, and fixed little-endian codecs for all 8 protocol events (`EVENTS.md`).

use crate::error::{AbiError, ProtocolError};
use crate::types::PubkeyBytes;

// ── Self-CPI Envelope & Canonical Discriminators (`EVENTS.md` §1.3, §2) ──────

/// Outer Self-CPI wrapper tag (`[0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d]`,
/// byte-reversed `sha256("anchor:event")[0..8]`, `EVENTS.md` §1.3).
pub const EVENT_IX_TAG_LE: [u8; 8] = [0xe4, 0x45, 0xa5, 0x2e, 0x51, 0xcb, 0x9a, 0x1d];

/// Big-endian hex representation of [`EVENT_IX_TAG_LE`] (`0xe445a52e51cb9a1d`).
pub const EVENT_IX_TAG_HEX_U64: u64 = 0xe445_a52e_51cb_9a1d;

/// Fixed byte length of the Self-CPI wire prefix (`8` B outer tag + `8` B event discriminator).
pub const EVENT_WIRE_HEADER_LEN: usize = 16;

/// `sha256("event:InitializeEvent")[0..8]` = `0xceafa9d0f1d223dd`.
pub const INITIALIZE_EVENT_DISCRIMINATOR: [u8; 8] =
    [0xce, 0xaf, 0xa9, 0xd0, 0xf1, 0xd2, 0x23, 0xdd];

/// `sha256("event:DepositEvent")[0..8]` = `0x78f83d531f8e6b90`.
pub const DEPOSIT_EVENT_DISCRIMINATOR: [u8; 8] = [0x78, 0xf8, 0x3d, 0x53, 0x1f, 0x8e, 0x6b, 0x90];

/// `sha256("event:WithdrawEvent")[0..8]` = `0x1609851aa02c47c0`.
pub const WITHDRAW_EVENT_DISCRIMINATOR: [u8; 8] = [0x16, 0x09, 0x85, 0x1a, 0xa0, 0x2c, 0x47, 0xc0];

/// `sha256("event:SwapEvent")[0..8]` = `0x40c6cde8260871e2`.
pub const SWAP_EVENT_DISCRIMINATOR: [u8; 8] = [0x40, 0xc6, 0xcd, 0xe8, 0x26, 0x08, 0x71, 0xe2];

/// `sha256("event:ZapEvent")[0..8]` = `0x84ff87815d1fde10`.
pub const ZAP_EVENT_DISCRIMINATOR: [u8; 8] = [0x84, 0xff, 0x87, 0x81, 0x5d, 0x1f, 0xde, 0x10];

/// `sha256("event:LpLockEvent")[0..8]` = `0xc13fc0bf9d7b0f7d`.
pub const LP_LOCK_EVENT_DISCRIMINATOR: [u8; 8] = [0xc1, 0x3f, 0xc0, 0xbf, 0x9d, 0x7b, 0x0f, 0x7d];

/// `sha256("event:FeeClaimEvent")[0..8]` = `0x799a5708ea35dc3f`.
pub const FEE_CLAIM_EVENT_DISCRIMINATOR: [u8; 8] = [0x79, 0x9a, 0x57, 0x08, 0xea, 0x35, 0xdc, 0x3f];

/// `sha256("event:ExcessLamportsSweptEvent")[0..8]` = `0xc5594a6a9f9284ff`.
pub const EXCESS_LAMPORTS_SWEPT_EVENT_DISCRIMINATOR: [u8; 8] =
    [0xc5, 0x59, 0x4a, 0x6a, 0x9f, 0x92, 0x84, 0xff];

/// `sha256("event:PoolStatusUpdatedEvent")[0..8]` = `0x683081d0e5c11315`.
pub const POOL_STATUS_UPDATED_EVENT_DISCRIMINATOR: [u8; 8] =
    [0x68, 0x30, 0x81, 0xd0, 0xe5, 0xc1, 0x13, 0x15];

/// `sha256("event:AmmConfigInitializedEvent")[0..8]` = `0x590b2a0eadcbde7b`.
pub const AMM_CONFIG_INITIALIZED_EVENT_DISCRIMINATOR: [u8; 8] =
    [0x59, 0x0b, 0x2a, 0x0e, 0xad, 0xcb, 0xde, 0x7b];

/// `sha256("event:PoolCleanedUpEvent")[0..8]` = `0x8e8441c7107eae7d`.
pub const POOL_CLEANED_UP_EVENT_DISCRIMINATOR: [u8; 8] =
    [0x8e, 0x84, 0x41, 0xc7, 0x10, 0x7e, 0xae, 0x7d];

/// Anti-spoofing entrypoint check (`EVENTS.md` §1.3 item 4):
/// Verifies that an instruction beginning with [`EVENT_IX_TAG_LE`] was invoked via `invoke_signed`
/// by the program's own `EVENT_AUTHORITY_PDA` (`accounts[0].key == expected && is_signer == true`),
/// reverting with [`ProtocolError::UnauthorizedEventEmission`] (`6009`) otherwise.
#[inline]
pub fn verify_event_authority_signer(
    account_0_key: &PubkeyBytes,
    expected_event_authority: &PubkeyBytes,
    account_0_is_signer: bool,
) -> Result<(), ProtocolError> {
    if !account_0_is_signer || account_0_key != expected_event_authority {
        return Err(ProtocolError::UnauthorizedEventEmission);
    }
    Ok(())
}

// ── Internal LE Slice Helpers ────────────────────────────────────────────────

#[inline]
fn validate_wire_envelope<'a>(
    wire: &'a [u8],
    expected_disc: &[u8; 8],
    expected_wire_len: usize,
) -> Result<&'a [u8], AbiError> {
    if wire.len() < 8 || wire[0..8] != EVENT_IX_TAG_LE {
        return Err(AbiError::InvalidOuterEventTag);
    }
    if wire.len() < EVENT_WIRE_HEADER_LEN {
        return Err(AbiError::InvalidLength {
            expected: expected_wire_len,
            actual: wire.len(),
        });
    }
    if &wire[8..16] != expected_disc {
        let mut disc = [0u8; 8];
        disc.copy_from_slice(&wire[8..16]);
        return Err(AbiError::UnknownEventDiscriminator(disc));
    }
    if wire.len() != expected_wire_len {
        return Err(AbiError::InvalidLength {
            expected: expected_wire_len,
            actual: wire.len(),
        });
    }
    Ok(&wire[EVENT_WIRE_HEADER_LEN..])
}

#[inline]
fn require_zero_reserved(slice: &[u8]) -> Result<(), AbiError> {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] != 0 {
            return Err(AbiError::NonZeroPaddingOrReserved);
        }
        i += 1;
    }
    Ok(())
}

#[inline]
fn read_pubkey(buf: &[u8], offset: usize) -> PubkeyBytes {
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf[offset..offset + 32]);
    out
}

#[inline]
fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

#[inline]
fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

#[inline]
fn read_u64(buf: &[u8], offset: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[offset..offset + 8]);
    u64::from_le_bytes(b)
}

#[inline]
fn read_i64(buf: &[u8], offset: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[offset..offset + 8]);
    i64::from_le_bytes(b)
}

// ── 3.1 `InitializeEvent` (`280` B Payload / `296` B Wire) ───────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializeEvent {
    pub pool_state: PubkeyBytes,   //   0..32   (wire  16..48)
    pub amm_config: PubkeyBytes,   //  32..64   (wire  48..80)
    pub pool_creator: PubkeyBytes, //  64..96   (wire  80..112)
    pub token_0_mint: PubkeyBytes, //  96..128  (wire 112..144)
    pub token_1_mint: PubkeyBytes, // 128..160  (wire 144..176)
    pub lp_mint: PubkeyBytes,      // 160..192  (wire 176..208)
    pub init_amount_0: u64,        // 192..200  (wire 208..216)
    pub init_amount_1: u64,        // 200..208  (wire 216..224)
    pub lp_minted_to_creator: u64, // 208..216  (wire 224..232)
    pub locked_minimum_lp: u64,    // 216..224  (wire 232..240)
    pub open_time: i64,            // 224..232  (wire 240..248)
    pub timestamp: i64,            // 232..240  (wire 248..256)
    pub slot: u64,                 // 240..248  (wire 256..264)
    pub trade_fee_rate: u32,       // 248..252  (wire 264..268)
    pub protocol_fee_rate: u32,    // 252..256  (wire 268..272)
    pub fund_fee_rate: u32,        // 256..260  (wire 272..276)
    pub creator_fee_rate: u32,     // 260..264  (wire 276..280)
    pub curve_type: u8,            // 264..265  (wire 280..281)
    pub addressing_mode: u8,       // 265..266  (wire 281..282)
    pub mint_0_decimals: u8,       // 266..267  (wire 282..283)
    pub mint_1_decimals: u8,       // 267..268  (wire 283..284)
    pub token_program_flags: u8,   // 268..269  (wire 284..285)
    pub fee_mode: u8,              // 269..270  (wire 285..286)
    pub fee_collection_mode: u8,   // 270..271  (wire 286..287)
    pub has_twap: u8,              // 271..272  (wire 287..288)
    pub pool_nonce: u16,           // 272..274  (wire 288..290)
    pub reserved: [u8; 6],         // 274..280  (wire 290..296)
}

const _: () = assert!(
    core::mem::size_of::<InitializeEvent>() == 280 && core::mem::align_of::<InitializeEvent>() == 8
);

impl InitializeEvent {
    pub const DISCRIMINATOR: [u8; 8] = INITIALIZE_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 280;
    pub const WIRE_LEN: usize = 296;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.amm_config);
        p[64..96].copy_from_slice(&self.pool_creator);
        p[96..128].copy_from_slice(&self.token_0_mint);
        p[128..160].copy_from_slice(&self.token_1_mint);
        p[160..192].copy_from_slice(&self.lp_mint);
        p[192..200].copy_from_slice(&self.init_amount_0.to_le_bytes());
        p[200..208].copy_from_slice(&self.init_amount_1.to_le_bytes());
        p[208..216].copy_from_slice(&self.lp_minted_to_creator.to_le_bytes());
        p[216..224].copy_from_slice(&self.locked_minimum_lp.to_le_bytes());
        p[224..232].copy_from_slice(&self.open_time.to_le_bytes());
        p[232..240].copy_from_slice(&self.timestamp.to_le_bytes());
        p[240..248].copy_from_slice(&self.slot.to_le_bytes());
        p[248..252].copy_from_slice(&self.trade_fee_rate.to_le_bytes());
        p[252..256].copy_from_slice(&self.protocol_fee_rate.to_le_bytes());
        p[256..260].copy_from_slice(&self.fund_fee_rate.to_le_bytes());
        p[260..264].copy_from_slice(&self.creator_fee_rate.to_le_bytes());
        p[264] = self.curve_type;
        p[265] = self.addressing_mode;
        p[266] = self.mint_0_decimals;
        p[267] = self.mint_1_decimals;
        p[268] = self.token_program_flags;
        p[269] = self.fee_mode;
        p[270] = self.fee_collection_mode;
        p[271] = self.has_twap;
        p[272..274].copy_from_slice(&self.pool_nonce.to_le_bytes());
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[274..280])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            amm_config: read_pubkey(p, 32),
            pool_creator: read_pubkey(p, 64),
            token_0_mint: read_pubkey(p, 96),
            token_1_mint: read_pubkey(p, 128),
            lp_mint: read_pubkey(p, 160),
            init_amount_0: read_u64(p, 192),
            init_amount_1: read_u64(p, 200),
            lp_minted_to_creator: read_u64(p, 208),
            locked_minimum_lp: read_u64(p, 216),
            open_time: read_i64(p, 224),
            timestamp: read_i64(p, 232),
            slot: read_u64(p, 240),
            trade_fee_rate: read_u32(p, 248),
            protocol_fee_rate: read_u32(p, 252),
            fund_fee_rate: read_u32(p, 256),
            creator_fee_rate: read_u32(p, 260),
            curve_type: p[264],
            addressing_mode: p[265],
            mint_0_decimals: p[266],
            mint_1_decimals: p[267],
            token_program_flags: p[268],
            fee_mode: p[269],
            fee_collection_mode: p[270],
            has_twap: p[271],
            pool_nonce: read_u16(p, 272),
            reserved: [0; 6],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.2 `DepositEvent` (`160` B Payload / `176` B Wire) ──────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositEvent {
    pub pool_state: PubkeyBytes,    //   0..32   (wire  16..48)
    pub depositor: PubkeyBytes,     //  32..64   (wire  48..80)
    pub gross_amount_0_in: u64,     //  64..72   (wire  80..88)
    pub gross_amount_1_in: u64,     //  72..80   (wire  88..96)
    pub net_amount_0_received: u64, //  80..88   (wire  96..104)
    pub net_amount_1_received: u64, //  88..96   (wire 104..112)
    pub lp_tokens_minted: u64,      //  96..104  (wire 112..120)
    pub post_reserve_0: u64,        // 104..112  (wire 120..128)
    pub post_reserve_1: u64,        // 112..120  (wire 128..136)
    pub post_lp_supply: u64,        // 120..128  (wire 136..144)
    pub transfer_fee_0: u64,        // 128..136  (wire 144..152)
    pub transfer_fee_1: u64,        // 136..144  (wire 152..160)
    pub timestamp: i64,             // 144..152  (wire 160..168)
    pub slot: u64,                  // 152..160  (wire 168..176)
}

const _: () = assert!(
    core::mem::size_of::<DepositEvent>() == 160 && core::mem::align_of::<DepositEvent>() == 8
);

impl DepositEvent {
    pub const DISCRIMINATOR: [u8; 8] = DEPOSIT_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 160;
    pub const WIRE_LEN: usize = 176;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.depositor);
        p[64..72].copy_from_slice(&self.gross_amount_0_in.to_le_bytes());
        p[72..80].copy_from_slice(&self.gross_amount_1_in.to_le_bytes());
        p[80..88].copy_from_slice(&self.net_amount_0_received.to_le_bytes());
        p[88..96].copy_from_slice(&self.net_amount_1_received.to_le_bytes());
        p[96..104].copy_from_slice(&self.lp_tokens_minted.to_le_bytes());
        p[104..112].copy_from_slice(&self.post_reserve_0.to_le_bytes());
        p[112..120].copy_from_slice(&self.post_reserve_1.to_le_bytes());
        p[120..128].copy_from_slice(&self.post_lp_supply.to_le_bytes());
        p[128..136].copy_from_slice(&self.transfer_fee_0.to_le_bytes());
        p[136..144].copy_from_slice(&self.transfer_fee_1.to_le_bytes());
        p[144..152].copy_from_slice(&self.timestamp.to_le_bytes());
        p[152..160].copy_from_slice(&self.slot.to_le_bytes());
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            depositor: read_pubkey(p, 32),
            gross_amount_0_in: read_u64(p, 64),
            gross_amount_1_in: read_u64(p, 72),
            net_amount_0_received: read_u64(p, 80),
            net_amount_1_received: read_u64(p, 88),
            lp_tokens_minted: read_u64(p, 96),
            post_reserve_0: read_u64(p, 104),
            post_reserve_1: read_u64(p, 112),
            post_lp_supply: read_u64(p, 120),
            transfer_fee_0: read_u64(p, 128),
            transfer_fee_1: read_u64(p, 136),
            timestamp: read_i64(p, 144),
            slot: read_u64(p, 152),
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.3 `WithdrawEvent` (`160` B Payload / `176` B Wire) ─────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawEvent {
    pub pool_state: PubkeyBytes,    //   0..32   (wire  16..48)
    pub withdrawer: PubkeyBytes,    //  32..64   (wire  48..80)
    pub lp_tokens_burned: u64,      //  64..72   (wire  80..88)
    pub gross_amount_0_out: u64,    //  72..80   (wire  88..96)
    pub gross_amount_1_out: u64,    //  80..88   (wire  96..104)
    pub net_amount_0_received: u64, //  88..96   (wire 104..112)
    pub net_amount_1_received: u64, //  96..104  (wire 112..120)
    pub post_reserve_0: u64,        // 104..112  (wire 120..128)
    pub post_reserve_1: u64,        // 112..120  (wire 128..136)
    pub post_lp_supply: u64,        // 120..128  (wire 136..144)
    pub transfer_fee_0: u64,        // 128..136  (wire 144..152)
    pub transfer_fee_1: u64,        // 136..144  (wire 152..160)
    pub timestamp: i64,             // 144..152  (wire 160..168)
    pub slot: u64,                  // 152..160  (wire 168..176)
}

const _: () = assert!(
    core::mem::size_of::<WithdrawEvent>() == 160 && core::mem::align_of::<WithdrawEvent>() == 8
);

impl WithdrawEvent {
    pub const DISCRIMINATOR: [u8; 8] = WITHDRAW_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 160;
    pub const WIRE_LEN: usize = 176;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.withdrawer);
        p[64..72].copy_from_slice(&self.lp_tokens_burned.to_le_bytes());
        p[72..80].copy_from_slice(&self.gross_amount_0_out.to_le_bytes());
        p[80..88].copy_from_slice(&self.gross_amount_1_out.to_le_bytes());
        p[88..96].copy_from_slice(&self.net_amount_0_received.to_le_bytes());
        p[96..104].copy_from_slice(&self.net_amount_1_received.to_le_bytes());
        p[104..112].copy_from_slice(&self.post_reserve_0.to_le_bytes());
        p[112..120].copy_from_slice(&self.post_reserve_1.to_le_bytes());
        p[120..128].copy_from_slice(&self.post_lp_supply.to_le_bytes());
        p[128..136].copy_from_slice(&self.transfer_fee_0.to_le_bytes());
        p[136..144].copy_from_slice(&self.transfer_fee_1.to_le_bytes());
        p[144..152].copy_from_slice(&self.timestamp.to_le_bytes());
        p[152..160].copy_from_slice(&self.slot.to_le_bytes());
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            withdrawer: read_pubkey(p, 32),
            lp_tokens_burned: read_u64(p, 64),
            gross_amount_0_out: read_u64(p, 72),
            gross_amount_1_out: read_u64(p, 80),
            net_amount_0_received: read_u64(p, 88),
            net_amount_1_received: read_u64(p, 96),
            post_reserve_0: read_u64(p, 104),
            post_reserve_1: read_u64(p, 112),
            post_lp_supply: read_u64(p, 120),
            transfer_fee_0: read_u64(p, 128),
            transfer_fee_1: read_u64(p, 136),
            timestamp: read_i64(p, 144),
            slot: read_u64(p, 152),
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.4 `SwapEvent` (`224` B Payload / `240` B Wire) ─────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapEvent {
    pub pool_state: PubkeyBytes,    //   0..32   (wire  16..48)
    pub trader: PubkeyBytes,        //  32..64   (wire  48..80)
    pub referral_host: PubkeyBytes, //  64..96   (wire  80..112)
    pub gross_amount_in: u64,       //  96..104  (wire 112..120)
    pub net_amount_in: u64,         // 104..112  (wire 120..128)
    pub gross_amount_out: u64,      // 112..120  (wire 128..136)
    pub net_amount_out: u64,        // 120..128  (wire 136..144)
    pub trade_fee: u64,             // 128..136  (wire 144..152)
    pub protocol_fee: u64,          // 136..144  (wire 152..160)
    pub fund_fee: u64,              // 144..152  (wire 160..168)
    pub creator_fee: u64,           // 152..160  (wire 168..176)
    pub referral_fee: u64,          // 160..168  (wire 176..184)
    pub inbound_transfer_fee: u64,  // 168..176  (wire 184..192)
    pub outbound_transfer_fee: u64, // 176..184  (wire 192..200)
    pub post_reserve_0: u64,        // 184..192  (wire 200..208)
    pub post_reserve_1: u64,        // 192..200  (wire 208..216)
    pub timestamp: i64,             // 200..208  (wire 216..224)
    pub slot: u64,                  // 208..216  (wire 224..232)
    pub direction: u8,              // 216..217  (wire 232..233) - 0 = ZeroForOne, 1 = OneForZero
    pub exact_mode: u8,             // 217..218  (wire 233..234) - 0 = SwapBaseIn, 1 = SwapBaseOut
    pub fee_token_side: u8,         // 218..219  (wire 234..235) - 0 = Token 0, 1 = Token 1
    pub reserved: [u8; 5],          // 219..224  (wire 235..240)
}

const _: () =
    assert!(core::mem::size_of::<SwapEvent>() == 224 && core::mem::align_of::<SwapEvent>() == 8);

impl SwapEvent {
    pub const DISCRIMINATOR: [u8; 8] = SWAP_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 224;
    pub const WIRE_LEN: usize = 240;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.trader);
        p[64..96].copy_from_slice(&self.referral_host);
        p[96..104].copy_from_slice(&self.gross_amount_in.to_le_bytes());
        p[104..112].copy_from_slice(&self.net_amount_in.to_le_bytes());
        p[112..120].copy_from_slice(&self.gross_amount_out.to_le_bytes());
        p[120..128].copy_from_slice(&self.net_amount_out.to_le_bytes());
        p[128..136].copy_from_slice(&self.trade_fee.to_le_bytes());
        p[136..144].copy_from_slice(&self.protocol_fee.to_le_bytes());
        p[144..152].copy_from_slice(&self.fund_fee.to_le_bytes());
        p[152..160].copy_from_slice(&self.creator_fee.to_le_bytes());
        p[160..168].copy_from_slice(&self.referral_fee.to_le_bytes());
        p[168..176].copy_from_slice(&self.inbound_transfer_fee.to_le_bytes());
        p[176..184].copy_from_slice(&self.outbound_transfer_fee.to_le_bytes());
        p[184..192].copy_from_slice(&self.post_reserve_0.to_le_bytes());
        p[192..200].copy_from_slice(&self.post_reserve_1.to_le_bytes());
        p[200..208].copy_from_slice(&self.timestamp.to_le_bytes());
        p[208..216].copy_from_slice(&self.slot.to_le_bytes());
        p[216] = self.direction;
        p[217] = self.exact_mode;
        p[218] = self.fee_token_side;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[219..224])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            trader: read_pubkey(p, 32),
            referral_host: read_pubkey(p, 64),
            gross_amount_in: read_u64(p, 96),
            net_amount_in: read_u64(p, 104),
            gross_amount_out: read_u64(p, 112),
            net_amount_out: read_u64(p, 120),
            trade_fee: read_u64(p, 128),
            protocol_fee: read_u64(p, 136),
            fund_fee: read_u64(p, 144),
            creator_fee: read_u64(p, 152),
            referral_fee: read_u64(p, 160),
            inbound_transfer_fee: read_u64(p, 168),
            outbound_transfer_fee: read_u64(p, 176),
            post_reserve_0: read_u64(p, 184),
            post_reserve_1: read_u64(p, 192),
            timestamp: read_i64(p, 200),
            slot: read_u64(p, 208),
            direction: p[216],
            exact_mode: p[217],
            fee_token_side: p[218],
            reserved: [0; 5],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.5 `ZapEvent` (`184` B Payload / `200` B Wire) ──────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZapEvent {
    pub pool_state: PubkeyBytes,          //   0..32   (wire  16..48)
    pub user: PubkeyBytes,                //  32..64   (wire  48..80)
    pub gross_token_amount: u64,          //  64..72   (wire  80..88)
    pub net_token_amount: u64,            //  72..80   (wire  88..96)
    pub virtual_swap_amount: u64,         //  80..88   (wire  96..104)
    pub virtual_counterparty_amount: u64, //  88..96   (wire 104..112)
    pub lp_tokens_delta: u64,             //  96..104  (wire 112..120)
    pub swap_fee_charged: u64,            // 104..112  (wire 120..128)
    pub protocol_and_fund_fee: u64,       // 112..120  (wire 128..136)
    pub creator_fee: u64,                 // 120..128  (wire 136..144)
    pub transfer_fee: u64,                // 128..136  (wire 144..152)
    pub post_reserve_0: u64,              // 136..144  (wire 152..160)
    pub post_reserve_1: u64,              // 144..152  (wire 160..168)
    pub post_lp_supply: u64,              // 152..160  (wire 168..176)
    pub timestamp: i64,                   // 160..168  (wire 176..184)
    pub slot: u64,                        // 168..176  (wire 184..192)
    pub zap_direction: u8,                // 176..177  (wire 192..193) - 0 = ZapIn, 1 = ZapOut
    pub token_side: u8,                   // 177..178  (wire 193..194) - 0 = Token 0, 1 = Token 1
    pub reserved: [u8; 6],                // 178..184  (wire 194..200)
}

const _: () =
    assert!(core::mem::size_of::<ZapEvent>() == 184 && core::mem::align_of::<ZapEvent>() == 8);

impl ZapEvent {
    pub const DISCRIMINATOR: [u8; 8] = ZAP_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 184;
    pub const WIRE_LEN: usize = 200;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.user);
        p[64..72].copy_from_slice(&self.gross_token_amount.to_le_bytes());
        p[72..80].copy_from_slice(&self.net_token_amount.to_le_bytes());
        p[80..88].copy_from_slice(&self.virtual_swap_amount.to_le_bytes());
        p[88..96].copy_from_slice(&self.virtual_counterparty_amount.to_le_bytes());
        p[96..104].copy_from_slice(&self.lp_tokens_delta.to_le_bytes());
        p[104..112].copy_from_slice(&self.swap_fee_charged.to_le_bytes());
        p[112..120].copy_from_slice(&self.protocol_and_fund_fee.to_le_bytes());
        p[120..128].copy_from_slice(&self.creator_fee.to_le_bytes());
        p[128..136].copy_from_slice(&self.transfer_fee.to_le_bytes());
        p[136..144].copy_from_slice(&self.post_reserve_0.to_le_bytes());
        p[144..152].copy_from_slice(&self.post_reserve_1.to_le_bytes());
        p[152..160].copy_from_slice(&self.post_lp_supply.to_le_bytes());
        p[160..168].copy_from_slice(&self.timestamp.to_le_bytes());
        p[168..176].copy_from_slice(&self.slot.to_le_bytes());
        p[176] = self.zap_direction;
        p[177] = self.token_side;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[178..184])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            user: read_pubkey(p, 32),
            gross_token_amount: read_u64(p, 64),
            net_token_amount: read_u64(p, 72),
            virtual_swap_amount: read_u64(p, 80),
            virtual_counterparty_amount: read_u64(p, 88),
            lp_tokens_delta: read_u64(p, 96),
            swap_fee_charged: read_u64(p, 104),
            protocol_and_fund_fee: read_u64(p, 112),
            creator_fee: read_u64(p, 120),
            transfer_fee: read_u64(p, 128),
            post_reserve_0: read_u64(p, 136),
            post_reserve_1: read_u64(p, 144),
            post_lp_supply: read_u64(p, 152),
            timestamp: read_i64(p, 160),
            slot: read_u64(p, 168),
            zap_direction: p[176],
            token_side: p[177],
            reserved: [0; 6],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.6 `LpLockEvent` (`192` B Payload / `208` B Wire) ───────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpLockEvent {
    pub pool_state: PubkeyBytes,   //   0..32   (wire  16..48)
    pub lp_escrow: PubkeyBytes,    //  32..64   (wire  48..80)
    pub fee_key_mint: PubkeyBytes, //  64..96   (wire  80..112)
    pub actor: PubkeyBytes,        //  96..128  (wire 112..144)
    pub lp_amount_delta: u64,      // 128..136  (wire 144..152)
    pub remaining_locked_lp: u64,  // 136..144  (wire 152..160)
    pub start_timestamp: i64,      // 144..152  (wire 160..168)
    pub cliff_timestamp: i64,      // 152..160  (wire 168..176)
    pub end_timestamp: i64,        // 160..168  (wire 176..184)
    pub timestamp: i64,            // 168..176  (wire 184..192)
    pub slot: u64,                 // 176..184  (wire 192..200)
    pub action: u8, // 184..185  (wire 200..201) - 0 = LockCreated, 1 = VestedLpUnlocked
    pub lock_mode: u8, // 185..186  (wire 201..202) - 0 = Permanent, 1 = CliffLinearVesting
    pub reserved: [u8; 6], // 186..192  (wire 202..208)
}

const _: () = assert!(
    core::mem::size_of::<LpLockEvent>() == 192 && core::mem::align_of::<LpLockEvent>() == 8
);

impl LpLockEvent {
    pub const DISCRIMINATOR: [u8; 8] = LP_LOCK_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 192;
    pub const WIRE_LEN: usize = 208;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.lp_escrow);
        p[64..96].copy_from_slice(&self.fee_key_mint);
        p[96..128].copy_from_slice(&self.actor);
        p[128..136].copy_from_slice(&self.lp_amount_delta.to_le_bytes());
        p[136..144].copy_from_slice(&self.remaining_locked_lp.to_le_bytes());
        p[144..152].copy_from_slice(&self.start_timestamp.to_le_bytes());
        p[152..160].copy_from_slice(&self.cliff_timestamp.to_le_bytes());
        p[160..168].copy_from_slice(&self.end_timestamp.to_le_bytes());
        p[168..176].copy_from_slice(&self.timestamp.to_le_bytes());
        p[176..184].copy_from_slice(&self.slot.to_le_bytes());
        p[184] = self.action;
        p[185] = self.lock_mode;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[186..192])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            lp_escrow: read_pubkey(p, 32),
            fee_key_mint: read_pubkey(p, 64),
            actor: read_pubkey(p, 96),
            lp_amount_delta: read_u64(p, 128),
            remaining_locked_lp: read_u64(p, 136),
            start_timestamp: read_i64(p, 144),
            cliff_timestamp: read_i64(p, 152),
            end_timestamp: read_i64(p, 160),
            timestamp: read_i64(p, 168),
            slot: read_u64(p, 176),
            action: p[184],
            lock_mode: p[185],
            reserved: [0; 6],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.7 `FeeClaimEvent` (`176` B Payload / `192` B Wire) ─────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeClaimEvent {
    pub pool_state: PubkeyBytes,    //   0..32   (wire  16..48)
    pub claim_context: PubkeyBytes, //  32..64   (wire  48..80)
    pub recipient: PubkeyBytes,     //  64..96   (wire  80..112)
    pub fee_key_mint: PubkeyBytes,  //  96..128  (wire 112..144)
    pub amount_0_claimed: u64,      // 128..136  (wire 144..152)
    pub amount_1_claimed: u64,      // 136..144  (wire 152..160)
    pub lp_fee_shares_burned: u64,  // 144..152  (wire 160..168)
    pub timestamp: i64,             // 152..160  (wire 168..176)
    pub slot: u64,                  // 160..168  (wire 176..184)
    pub claim_kind: u8, // 168..169  (wire 184..185) - 0=LockedLpFeeKey,1=Creator,2=Protocol,3=Fund
    pub reserved: [u8; 7], // 169..176  (wire 185..192)
}

const _: () = assert!(
    core::mem::size_of::<FeeClaimEvent>() == 176 && core::mem::align_of::<FeeClaimEvent>() == 8
);

impl FeeClaimEvent {
    pub const DISCRIMINATOR: [u8; 8] = FEE_CLAIM_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 176;
    pub const WIRE_LEN: usize = 192;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.claim_context);
        p[64..96].copy_from_slice(&self.recipient);
        p[96..128].copy_from_slice(&self.fee_key_mint);
        p[128..136].copy_from_slice(&self.amount_0_claimed.to_le_bytes());
        p[136..144].copy_from_slice(&self.amount_1_claimed.to_le_bytes());
        p[144..152].copy_from_slice(&self.lp_fee_shares_burned.to_le_bytes());
        p[152..160].copy_from_slice(&self.timestamp.to_le_bytes());
        p[160..168].copy_from_slice(&self.slot.to_le_bytes());
        p[168] = self.claim_kind;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[169..176])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            claim_context: read_pubkey(p, 32),
            recipient: read_pubkey(p, 64),
            fee_key_mint: read_pubkey(p, 96),
            amount_0_claimed: read_u64(p, 128),
            amount_1_claimed: read_u64(p, 136),
            lp_fee_shares_burned: read_u64(p, 144),
            timestamp: read_i64(p, 152),
            slot: read_u64(p, 160),
            claim_kind: p[168],
            reserved: [0; 7],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.8 `ExcessLamportsSweptEvent` (`136` B Payload / `152` B Wire) ──────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExcessLamportsSweptEvent {
    pub target_account: PubkeyBytes, //   0..32   (wire  16..48)
    pub pool_state: PubkeyBytes,     //  32..64   (wire  48..80)
    pub recipient: PubkeyBytes,      //  64..96   (wire  80..112)
    pub lamports_swept: u64,         //  96..104  (wire 112..120)
    pub post_rent_minimum: u64,      // 104..112  (wire 120..128)
    pub timestamp: i64,              // 112..120  (wire 128..136)
    pub slot: u64,                   // 120..128  (wire 136..144)
    pub account_shape: u8, // 128..129  (wire 144..145) - 0=ProgramState,1=TokenVault,2=WsolSyncUnwrap
    pub reserved: [u8; 7], // 129..136  (wire 145..152)
}

const _: () = assert!(
    core::mem::size_of::<ExcessLamportsSweptEvent>() == 136
        && core::mem::align_of::<ExcessLamportsSweptEvent>() == 8
);

impl ExcessLamportsSweptEvent {
    pub const DISCRIMINATOR: [u8; 8] = EXCESS_LAMPORTS_SWEPT_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 136;
    pub const WIRE_LEN: usize = 152;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.target_account);
        p[32..64].copy_from_slice(&self.pool_state);
        p[64..96].copy_from_slice(&self.recipient);
        p[96..104].copy_from_slice(&self.lamports_swept.to_le_bytes());
        p[104..112].copy_from_slice(&self.post_rent_minimum.to_le_bytes());
        p[112..120].copy_from_slice(&self.timestamp.to_le_bytes());
        p[120..128].copy_from_slice(&self.slot.to_le_bytes());
        p[128] = self.account_shape;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[129..136])?;
        Ok(Self {
            target_account: read_pubkey(p, 0),
            pool_state: read_pubkey(p, 32),
            recipient: read_pubkey(p, 64),
            lamports_swept: read_u64(p, 96),
            post_rent_minimum: read_u64(p, 104),
            timestamp: read_i64(p, 112),
            slot: read_u64(p, 120),
            account_shape: p[128],
            reserved: [0; 7],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.9 `PoolStatusUpdatedEvent` (`120` B Payload / `136` B Wire) ────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolStatusUpdatedEvent {
    pub pool_state: PubkeyBytes, //   0..32  (wire  16..48)
    pub amm_config: PubkeyBytes, //  32..64  (wire  48..80)
    pub authority: PubkeyBytes,  //  64..96  (wire  80..112)
    pub timestamp: i64,          //  96..104 (wire 112..120)
    pub slot: u64,               // 104..112 (wire 120..128)
    pub old_status: u8,          // 112..113 (wire 128..129)
    pub new_status: u8,          // 113..114 (wire 129..130)
    pub authority_class: u8,     // 114..115 (wire 130..131) - 0 = OpsOrEmergency, 1 = UpgradeAuthority
    pub reserved: [u8; 5],       // 115..120 (wire 131..136)
}

const _: () = assert!(
    core::mem::size_of::<PoolStatusUpdatedEvent>() == 120
        && core::mem::align_of::<PoolStatusUpdatedEvent>() == 8
);

impl PoolStatusUpdatedEvent {
    pub const DISCRIMINATOR: [u8; 8] = POOL_STATUS_UPDATED_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 120;
    pub const WIRE_LEN: usize = 136;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.amm_config);
        p[64..96].copy_from_slice(&self.authority);
        p[96..104].copy_from_slice(&self.timestamp.to_le_bytes());
        p[104..112].copy_from_slice(&self.slot.to_le_bytes());
        p[112] = self.old_status;
        p[113] = self.new_status;
        p[114] = self.authority_class;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[115..120])?;
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            amm_config: read_pubkey(p, 32),
            authority: read_pubkey(p, 64),
            timestamp: read_i64(p, 96),
            slot: read_u64(p, 104),
            old_status: p[112],
            new_status: p[113],
            authority_class: p[114],
            reserved: [0; 5],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.10 `AmmConfigInitializedEvent` (`248` B Payload / `264` B Wire) ────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmmConfigInitializedEvent {
    pub amm_config: PubkeyBytes,                //   0..32  (wire  16..48)
    pub authority: PubkeyBytes,                 //  32..64  (wire  48..80)
    pub ops_authority: PubkeyBytes,             //  64..96  (wire  80..112)
    pub protocol_fee_recipient: PubkeyBytes,    //  96..128 (wire 112..144)
    pub fund_fee_recipient: PubkeyBytes,        // 128..160 (wire 144..176)
    pub emergency_pause_authority: PubkeyBytes, // 160..192 (wire 176..208)
    pub create_pool_fee_lamports: u64,          // 192..200 (wire 208..216)
    pub timestamp: i64,                         // 200..208 (wire 216..224)
    pub slot: u64,                              // 208..216 (wire 224..232)
    pub trade_fee_rate: u32,                    // 216..220 (wire 232..236)
    pub protocol_fee_rate: u32,                 // 220..224 (wire 236..240)
    pub fund_fee_rate: u32,                     // 224..228 (wire 240..244)
    pub default_creator_fee_rate: u32,          // 228..232 (wire 244..248)
    pub referral_carveout_rate: u32,            // 232..236 (wire 248..252)
    pub curve_support_mask: u32,                // 236..240 (wire 252..256)
    pub index: u16,                             // 240..242 (wire 256..258)
    pub disable_create_pool: u8,                // 242..243 (wire 258..259)
    pub authority_class: u8,                    // 243..244 (wire 259..260) - 0 = RootOpsAuthority, 1 = UpgradeAuthority
    pub reserved: [u8; 4],                      // 244..248 (wire 260..264)
}

const _: () = assert!(
    core::mem::size_of::<AmmConfigInitializedEvent>() == 248
        && core::mem::align_of::<AmmConfigInitializedEvent>() == 8
);

impl AmmConfigInitializedEvent {
    pub const DISCRIMINATOR: [u8; 8] = AMM_CONFIG_INITIALIZED_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 248;
    pub const WIRE_LEN: usize = 264;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.amm_config);
        p[32..64].copy_from_slice(&self.authority);
        p[64..96].copy_from_slice(&self.ops_authority);
        p[96..128].copy_from_slice(&self.protocol_fee_recipient);
        p[128..160].copy_from_slice(&self.fund_fee_recipient);
        p[160..192].copy_from_slice(&self.emergency_pause_authority);
        p[192..200].copy_from_slice(&self.create_pool_fee_lamports.to_le_bytes());
        p[200..208].copy_from_slice(&self.timestamp.to_le_bytes());
        p[208..216].copy_from_slice(&self.slot.to_le_bytes());
        p[216..220].copy_from_slice(&self.trade_fee_rate.to_le_bytes());
        p[220..224].copy_from_slice(&self.protocol_fee_rate.to_le_bytes());
        p[224..228].copy_from_slice(&self.fund_fee_rate.to_le_bytes());
        p[228..232].copy_from_slice(&self.default_creator_fee_rate.to_le_bytes());
        p[232..236].copy_from_slice(&self.referral_carveout_rate.to_le_bytes());
        p[236..240].copy_from_slice(&self.curve_support_mask.to_le_bytes());
        p[240..242].copy_from_slice(&self.index.to_le_bytes());
        p[242] = self.disable_create_pool;
        p[243] = self.authority_class;
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        require_zero_reserved(&p[244..248])?;
        Ok(Self {
            amm_config: read_pubkey(p, 0),
            authority: read_pubkey(p, 32),
            ops_authority: read_pubkey(p, 64),
            protocol_fee_recipient: read_pubkey(p, 96),
            fund_fee_recipient: read_pubkey(p, 128),
            emergency_pause_authority: read_pubkey(p, 160),
            create_pool_fee_lamports: read_u64(p, 192),
            timestamp: read_i64(p, 200),
            slot: read_u64(p, 208),
            trade_fee_rate: read_u32(p, 216),
            protocol_fee_rate: read_u32(p, 220),
            fund_fee_rate: read_u32(p, 224),
            default_creator_fee_rate: read_u32(p, 228),
            referral_carveout_rate: read_u32(p, 232),
            curve_support_mask: read_u32(p, 236),
            index: read_u16(p, 240),
            disable_create_pool: p[242],
            authority_class: p[243],
            reserved: [0; 4],
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── 3.11 `PoolCleanedUpEvent` (`120` B Payload / `136` B Wire) ────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolCleanedUpEvent {
    pub pool_state: PubkeyBytes,   //   0..32  (wire  16..48)
    pub pool_creator: PubkeyBytes, //  32..64  (wire  48..80)
    pub caller: PubkeyBytes,       //  64..96  (wire  80..112)
    pub lamports_returned: u64,    //  96..104 (wire 112..120)
    pub timestamp: i64,            // 104..112 (wire 120..128)
    pub slot: u64,                 // 112..120 (wire 128..136)
}

const _: () = assert!(
    core::mem::size_of::<PoolCleanedUpEvent>() == 120
        && core::mem::align_of::<PoolCleanedUpEvent>() == 8
);

impl PoolCleanedUpEvent {
    pub const DISCRIMINATOR: [u8; 8] = POOL_CLEANED_UP_EVENT_DISCRIMINATOR;
    pub const PAYLOAD_LEN: usize = 120;
    pub const WIRE_LEN: usize = 136;

    pub fn encode_payload(&self) -> [u8; Self::PAYLOAD_LEN] {
        let mut p = [0u8; Self::PAYLOAD_LEN];
        p[0..32].copy_from_slice(&self.pool_state);
        p[32..64].copy_from_slice(&self.pool_creator);
        p[64..96].copy_from_slice(&self.caller);
        p[96..104].copy_from_slice(&self.lamports_returned.to_le_bytes());
        p[104..112].copy_from_slice(&self.timestamp.to_le_bytes());
        p[112..120].copy_from_slice(&self.slot.to_le_bytes());
        p
    }

    pub fn encode_wire(&self) -> [u8; Self::WIRE_LEN] {
        let mut w = [0u8; Self::WIRE_LEN];
        w[0..8].copy_from_slice(&EVENT_IX_TAG_LE);
        w[8..16].copy_from_slice(&Self::DISCRIMINATOR);
        w[16..].copy_from_slice(&self.encode_payload());
        w
    }

    pub fn decode_payload(p: &[u8]) -> Result<Self, AbiError> {
        if p.len() != Self::PAYLOAD_LEN {
            return Err(AbiError::InvalidLength {
                expected: Self::PAYLOAD_LEN,
                actual: p.len(),
            });
        }
        Ok(Self {
            pool_state: read_pubkey(p, 0),
            pool_creator: read_pubkey(p, 32),
            caller: read_pubkey(p, 64),
            lamports_returned: read_u64(p, 96),
            timestamp: read_i64(p, 104),
            slot: read_u64(p, 112),
        })
    }

    pub fn decode_wire(wire: &[u8]) -> Result<Self, AbiError> {
        let p = validate_wire_envelope(wire, &Self::DISCRIMINATOR, Self::WIRE_LEN)?;
        Self::decode_payload(p)
    }
}

// ── Unified Yellowstone gRPC / SDK `emit_cpi!` Wire Decoder ──────────────────

/// Decoded Self-CPI `emit_cpi!` event across all canonical protocol events (`EVENTS.md` §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AmmEvent {
    Initialize(InitializeEvent),
    Deposit(DepositEvent),
    Withdraw(WithdrawEvent),
    Swap(SwapEvent),
    Zap(ZapEvent),
    LpLock(LpLockEvent),
    FeeClaim(FeeClaimEvent),
    ExcessLamportsSwept(ExcessLamportsSweptEvent),
    PoolStatusUpdated(PoolStatusUpdatedEvent),
    AmmConfigInitialized(AmmConfigInitializedEvent),
    PoolCleanedUp(PoolCleanedUpEvent),
}

/// Decodes a `meta.innerInstructions` Self-CPI wire buffer (`0..8` = [`EVENT_IX_TAG_LE`],
/// `8..16` = event discriminator, `16..` = fixed LE payload) into [`AmmEvent`].
pub fn decode_cpi_event(inner_ix_data: &[u8]) -> Result<AmmEvent, AbiError> {
    if inner_ix_data.len() < 8 || inner_ix_data[0..8] != EVENT_IX_TAG_LE {
        return Err(AbiError::InvalidOuterEventTag);
    }
    if inner_ix_data.len() < EVENT_WIRE_HEADER_LEN {
        return Err(AbiError::InvalidLength {
            expected: EVENT_WIRE_HEADER_LEN,
            actual: inner_ix_data.len(),
        });
    }
    let mut disc = [0u8; 8];
    disc.copy_from_slice(&inner_ix_data[8..16]);
    match disc {
        INITIALIZE_EVENT_DISCRIMINATOR => {
            InitializeEvent::decode_wire(inner_ix_data).map(AmmEvent::Initialize)
        }
        DEPOSIT_EVENT_DISCRIMINATOR => {
            DepositEvent::decode_wire(inner_ix_data).map(AmmEvent::Deposit)
        }
        WITHDRAW_EVENT_DISCRIMINATOR => {
            WithdrawEvent::decode_wire(inner_ix_data).map(AmmEvent::Withdraw)
        }
        SWAP_EVENT_DISCRIMINATOR => SwapEvent::decode_wire(inner_ix_data).map(AmmEvent::Swap),
        ZAP_EVENT_DISCRIMINATOR => ZapEvent::decode_wire(inner_ix_data).map(AmmEvent::Zap),
        LP_LOCK_EVENT_DISCRIMINATOR => {
            LpLockEvent::decode_wire(inner_ix_data).map(AmmEvent::LpLock)
        }
        FEE_CLAIM_EVENT_DISCRIMINATOR => {
            FeeClaimEvent::decode_wire(inner_ix_data).map(AmmEvent::FeeClaim)
        }
        EXCESS_LAMPORTS_SWEPT_EVENT_DISCRIMINATOR => {
            ExcessLamportsSweptEvent::decode_wire(inner_ix_data).map(AmmEvent::ExcessLamportsSwept)
        }
        POOL_STATUS_UPDATED_EVENT_DISCRIMINATOR => {
            PoolStatusUpdatedEvent::decode_wire(inner_ix_data).map(AmmEvent::PoolStatusUpdated)
        }
        AMM_CONFIG_INITIALIZED_EVENT_DISCRIMINATOR => {
            AmmConfigInitializedEvent::decode_wire(inner_ix_data)
                .map(AmmEvent::AmmConfigInitialized)
        }
        POOL_CLEANED_UP_EVENT_DISCRIMINATOR => {
            PoolCleanedUpEvent::decode_wire(inner_ix_data).map(AmmEvent::PoolCleanedUp)
        }
        unknown => Err(AbiError::UnknownEventDiscriminator(unknown)),
    }
}
