//! Exhaustive ABI layout, SHA-256 discriminator, Base58 constant, zero-copy slice cast,
//! sovereign-exit status bitmask, instruction round-trip, Self-CPI event round-trip,
//! and numeric error code verification suite for `crates/amm-abi` (`TRE-53`).

use core::mem::{align_of, offset_of, size_of};

use amm_abi::*;

// ── Pure-Rust RFC 6234 SHA-256 Reference Implementation (Zero Dependencies) ──

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (msg.len() as u64) * 8;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_disc(preimage: &[u8]) -> [u8; 8] {
    let digest = sha256(preimage);
    let mut disc = [0u8; 8];
    disc.copy_from_slice(&digest[0..8]);
    disc
}

// ── Pure-Rust Base58 Decoder for Program ID Constant Verification ────────────

fn decode_base58_32(input: &str) -> [u8; 32] {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits = vec![0u8];
    for byte in input.bytes() {
        let val = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .expect("valid base58 char") as u32;
        let mut carry = val;
        for d in &mut digits {
            carry += (*d as u32) * 58;
            *d = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            digits.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut out = Vec::with_capacity(32);
    out.resize(leading_zeros, 0u8);
    for &b in digits.iter().rev() {
        if out.len() == leading_zeros && b == 0 && digits.len() == 1 {
            continue;
        }
        out.push(b);
    }
    assert_eq!(out.len(), 32, "decoded pubkey length for {input}");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// 8-byte aligned byte buffer helper for zero-copy slice tests.
#[repr(C, align(8))]
struct AlignedBuf<const N: usize>([u8; N]);

impl<const N: usize> AlignedBuf<N> {
    const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

fn pubkey_fill(seed: u8) -> PubkeyBytes {
    let mut pk = [0u8; 32];
    for (i, b) in pk.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    pk
}

// ── 1. Cross-Target 128-Bit Little-Endian Wrappers ───────────────────────────

#[test]
fn u128le_and_i128le_layout_roundtrip_and_ordering() {
    assert_eq!(size_of::<U128Le>(), 16);
    assert_eq!(align_of::<U128Le>(), 8);
    assert_eq!(size_of::<I128Le>(), 16);
    assert_eq!(align_of::<I128Le>(), 8);

    let u_samples: [u128; 7] = [
        0,
        1,
        u64::MAX as u128,
        1u128 << 64,
        (1u128 << 64) + 42,
        0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        u128::MAX,
    ];
    for val in u_samples {
        let wrapped = U128Le::from_u128(val);
        assert_eq!(wrapped.to_u128(), val);
        assert_eq!(wrapped.to_le_bytes(), val.to_le_bytes());
        assert_eq!(U128Le::from_le_bytes(val.to_le_bytes()), wrapped);
    }
    // Critical regression check: high word must dominate ordering over low word!
    assert!(U128Le::from_u128(1u128 << 64) > U128Le::from_u128(u64::MAX as u128));
    assert_eq!(U128Le::Q64.to_words(), [0, 1]);

    let i_samples: [i128; 8] = [
        i128::MIN,
        i128::MIN + 1,
        -(1i128 << 64) - 7,
        -1,
        0,
        1,
        (1i128 << 64) + 7,
        i128::MAX,
    ];
    for val in i_samples {
        let wrapped = I128Le::from_i128(val);
        assert_eq!(wrapped.to_i128(), val);
        assert_eq!(wrapped.to_le_bytes(), val.to_le_bytes());
        assert_eq!(I128Le::from_le_bytes(val.to_le_bytes()), wrapped);
    }
    for pair in i_samples.windows(2) {
        assert!(I128Le::from_i128(pair[0]) < I128Le::from_i128(pair[1]));
    }
}

// ── 2. Cryptographic SHA-256 Discriminator & Base58 Constant Proofs ──────────

#[test]
fn all_account_and_event_discriminators_match_sha256_spec() {
    // NIST SHA-256 sanity vector ("abc")
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );

    // 5 Account discriminators (`SPEC.md` §2 & `TOKEN_2022_MATRIX.md` §3)
    assert_eq!(sha256_disc(b"account:PoolState"), POOL_STATE_DISCRIMINATOR);
    assert_eq!(
        u64::from_be_bytes(POOL_STATE_DISCRIMINATOR),
        0xf7ed_e3f5_d7c3_de46
    );
    assert_eq!(sha256_disc(b"account:AmmConfig"), AMM_CONFIG_DISCRIMINATOR);
    assert_eq!(
        u64::from_be_bytes(AMM_CONFIG_DISCRIMINATOR),
        0xdaf4_2168_cbcb_2b6f
    );
    assert_eq!(
        sha256_disc(b"account:LpEscrowState"),
        LP_ESCROW_STATE_DISCRIMINATOR
    );
    assert_eq!(
        u64::from_be_bytes(LP_ESCROW_STATE_DISCRIMINATOR),
        0x940a_4d44_ee4b_408d
    );
    assert_eq!(
        sha256_disc(b"account:SupportMintBadge"),
        SUPPORT_MINT_BADGE_DISCRIMINATOR
    );
    assert_eq!(
        u64::from_be_bytes(SUPPORT_MINT_BADGE_DISCRIMINATOR),
        0xf88b_bc27_337c_b25e
    );
    assert_eq!(
        sha256_disc(b"account:VerifiedHookRegistryEntry"),
        VERIFIED_HOOK_REGISTRY_DISCRIMINATOR
    );
    assert_eq!(
        u64::from_be_bytes(VERIFIED_HOOK_REGISTRY_DISCRIMINATOR),
        0x0852_ec35_da50_9195
    );

    // Outer Self-CPI tag: byte-reversed `sha256("anchor:event")[0..8]` (`EVENTS.md` §1.3)
    let mut anchor_event_rev = sha256_disc(b"anchor:event");
    anchor_event_rev.reverse();
    assert_eq!(anchor_event_rev, EVENT_IX_TAG_LE);
    assert_eq!(u64::from_be_bytes(EVENT_IX_TAG_LE), EVENT_IX_TAG_HEX_U64);

    // 8 Event discriminators (`EVENTS.md` §2)
    assert_eq!(
        sha256_disc(b"event:InitializeEvent"),
        INITIALIZE_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:DepositEvent"),
        DEPOSIT_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:WithdrawEvent"),
        WITHDRAW_EVENT_DISCRIMINATOR
    );
    assert_eq!(sha256_disc(b"event:SwapEvent"), SWAP_EVENT_DISCRIMINATOR);
    assert_eq!(sha256_disc(b"event:ZapEvent"), ZAP_EVENT_DISCRIMINATOR);
    assert_eq!(
        sha256_disc(b"event:LpLockEvent"),
        LP_LOCK_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:FeeClaimEvent"),
        FEE_CLAIM_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:ExcessLamportsSweptEvent"),
        EXCESS_LAMPORTS_SWEPT_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:PoolStatusUpdatedEvent"),
        POOL_STATUS_UPDATED_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:AmmConfigInitializedEvent"),
        AMM_CONFIG_INITIALIZED_EVENT_DISCRIMINATOR
    );
    assert_eq!(
        sha256_disc(b"event:PoolCleanedUpEvent"),
        POOL_CLEANED_UP_EVENT_DISCRIMINATOR
    );
}

#[test]
fn canonical_solana_program_ids_and_token_2022_extension_ids_match_upstream() {
    assert_eq!(
        decode_base58_32("11111111111111111111111111111111"),
        SYSTEM_PROGRAM_ID
    );
    assert_eq!(
        decode_base58_32("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        SPL_TOKEN_PROGRAM_ID
    );
    assert_eq!(
        decode_base58_32("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"),
        SPL_TOKEN_2022_PROGRAM_ID
    );
    assert_eq!(
        decode_base58_32("So11111111111111111111111111111111111111112"),
        NATIVE_MINT_ID
    );
    assert_eq!(
        decode_base58_32("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"),
        SPL_MEMO_PROGRAM_ID
    );
    assert_eq!(
        decode_base58_32("BPFLoaderUpgradeab1e11111111111111111111111"),
        BPF_LOADER_UPGRADEABLE_ID
    );

    // Exact `spl_token_2022::extension::ExtensionType` `u16` discriminants (`TOKEN_2022_MATRIX.md`)
    assert_eq!(token_2022_extension::TRANSFER_FEE_CONFIG, 1);
    assert_eq!(token_2022_extension::TRANSFER_FEE_AMOUNT, 2);
    assert_eq!(token_2022_extension::MINT_CLOSE_AUTHORITY, 3);
    assert_eq!(token_2022_extension::CONFIDENTIAL_TRANSFER_MINT, 4);
    assert_eq!(token_2022_extension::CONFIDENTIAL_TRANSFER_ACCOUNT, 5);
    assert_eq!(token_2022_extension::DEFAULT_ACCOUNT_STATE, 6);
    assert_eq!(token_2022_extension::IMMUTABLE_OWNER, 7);
    assert_eq!(token_2022_extension::MEMO_TRANSFER, 8);
    assert_eq!(token_2022_extension::NON_TRANSFERABLE, 9);
    assert_eq!(token_2022_extension::INTEREST_BEARING_CONFIG, 10);
    assert_eq!(token_2022_extension::CPI_GUARD, 11);
    assert_eq!(token_2022_extension::PERMANENT_DELEGATE, 12);
    assert_eq!(token_2022_extension::NON_TRANSFERABLE_ACCOUNT, 13);
    assert_eq!(token_2022_extension::TRANSFER_HOOK, 14);
    assert_eq!(token_2022_extension::TRANSFER_HOOK_ACCOUNT, 15);
    assert_eq!(token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_CONFIG, 16);
    assert_eq!(token_2022_extension::CONFIDENTIAL_TRANSFER_FEE_AMOUNT, 17);
    assert_eq!(token_2022_extension::METADATA_POINTER, 18);
    assert_eq!(token_2022_extension::TOKEN_METADATA, 19);
    assert_eq!(token_2022_extension::GROUP_POINTER, 20);
    assert_eq!(token_2022_extension::TOKEN_GROUP, 21);
    assert_eq!(token_2022_extension::GROUP_MEMBER_POINTER, 22);
    assert_eq!(token_2022_extension::TOKEN_GROUP_MEMBER, 23);
    assert_eq!(token_2022_extension::CONFIDENTIAL_MINT_BURN, 24);
    assert_eq!(token_2022_extension::SCALED_UI_AMOUNT, 25);
    assert_eq!(token_2022_extension::PAUSABLE, 26);
    assert_eq!(token_2022_extension::PAUSABLE_ACCOUNT, 27);
}

// ── 3. Exhaustive `offset_of!` Account State Verification (`SPEC.md` §2) ─────

#[test]
fn pool_state_exact_512_byte_offsets_match_spec_table() {
    assert_eq!(size_of::<PoolState>(), 512);
    assert_eq!(align_of::<PoolState>(), 8);

    assert_eq!(offset_of!(PoolState, discriminator), 0);
    assert_eq!(offset_of!(PoolState, amm_config), 8);
    assert_eq!(offset_of!(PoolState, pool_creator), 40);
    assert_eq!(offset_of!(PoolState, token_0_mint), 72);
    assert_eq!(offset_of!(PoolState, token_1_mint), 104);
    assert_eq!(offset_of!(PoolState, token_0_vault), 136);
    assert_eq!(offset_of!(PoolState, token_1_vault), 168);
    assert_eq!(offset_of!(PoolState, lp_mint), 200);
    assert_eq!(offset_of!(PoolState, token_0_program), 232);
    assert_eq!(offset_of!(PoolState, token_1_program), 264);
    assert_eq!(offset_of!(PoolState, status), 296);
    assert_eq!(offset_of!(PoolState, curve_type), 297);
    assert_eq!(offset_of!(PoolState, addressing_mode), 298);
    assert_eq!(offset_of!(PoolState, pool_bump), 299);
    assert_eq!(offset_of!(PoolState, authority_bump), 300);
    assert_eq!(offset_of!(PoolState, mint_0_decimals), 301);
    assert_eq!(offset_of!(PoolState, mint_1_decimals), 302);
    assert_eq!(offset_of!(PoolState, lp_decimals), 303);
    assert_eq!(offset_of!(PoolState, token_program_flags), 304);
    assert_eq!(offset_of!(PoolState, fee_mode), 305);
    assert_eq!(offset_of!(PoolState, fee_collection_mode), 306);
    assert_eq!(offset_of!(PoolState, has_twap), 307);
    assert_eq!(offset_of!(PoolState, reentrancy_lock), 308);
    assert_eq!(offset_of!(PoolState, version), 309);
    assert_eq!(offset_of!(PoolState, pool_nonce), 310);
    assert_eq!(offset_of!(PoolState, trade_fee_rate), 312);
    assert_eq!(offset_of!(PoolState, protocol_fee_rate), 316);
    assert_eq!(offset_of!(PoolState, fund_fee_rate), 320);
    assert_eq!(offset_of!(PoolState, creator_fee_rate), 324);
    assert_eq!(offset_of!(PoolState, referral_carveout_rate), 328);
    assert_eq!(offset_of!(PoolState, compounding_rate), 332);
    assert_eq!(offset_of!(PoolState, lp_supply), 336);
    assert_eq!(offset_of!(PoolState, vault_0_amount), 344);
    assert_eq!(offset_of!(PoolState, vault_1_amount), 352);
    assert_eq!(offset_of!(PoolState, protocol_fees_token_0), 360);
    assert_eq!(offset_of!(PoolState, protocol_fees_token_1), 368);
    assert_eq!(offset_of!(PoolState, fund_fees_token_0), 376);
    assert_eq!(offset_of!(PoolState, fund_fees_token_1), 384);
    assert_eq!(offset_of!(PoolState, creator_fees_token_0), 392);
    assert_eq!(offset_of!(PoolState, creator_fees_token_1), 400);
    assert_eq!(offset_of!(PoolState, open_time), 408);
    assert_eq!(offset_of!(PoolState, created_at), 416);
    assert_eq!(offset_of!(PoolState, last_update_slot), 424);
    assert_eq!(offset_of!(PoolState, fee_growth_global_0_x64), 432);
    assert_eq!(offset_of!(PoolState, fee_growth_global_1_x64), 448);
    assert_eq!(offset_of!(PoolState, cumulative_volume_0), 464);
    assert_eq!(offset_of!(PoolState, cumulative_volume_1), 480);
    assert_eq!(offset_of!(PoolState, reserved), 496);
}

#[test]
fn twap_observation_and_extension_640_byte_offsets_match_spec_table() {
    assert_eq!(size_of::<TwapObservation>(), 32);
    assert_eq!(align_of::<TwapObservation>(), 8);
    assert_eq!(offset_of!(TwapObservation, block_timestamp), 0);
    assert_eq!(offset_of!(TwapObservation, slot), 8);
    assert_eq!(offset_of!(TwapObservation, tick_cumulative), 16);

    assert_eq!(size_of::<TwapExtension>(), 640);
    assert_eq!(align_of::<TwapExtension>(), 8);
    assert_eq!(offset_of!(TwapExtension, observation_index), 0);
    assert_eq!(offset_of!(TwapExtension, observation_cardinality), 2);
    assert_eq!(offset_of!(TwapExtension, max_tick_delta_per_slot), 4);
    assert_eq!(offset_of!(TwapExtension, min_observation_interval_sec), 8);
    assert_eq!(offset_of!(TwapExtension, last_truncated_tick), 12);
    assert_eq!(offset_of!(TwapExtension, last_observation_timestamp), 16);
    assert_eq!(offset_of!(TwapExtension, last_observation_slot), 24);
    assert_eq!(offset_of!(TwapExtension, last_sqrt_price_x64), 32);
    assert_eq!(offset_of!(TwapExtension, cumulative_tick_accumulator), 48);
    assert_eq!(offset_of!(TwapExtension, cumulative_liquidity_x64), 64);
    assert_eq!(offset_of!(TwapExtension, twap_reserved), 80);
    assert_eq!(offset_of!(TwapExtension, observations), 128);

    // Absolute extended PoolState offsets (`512..1152`)
    assert_eq!(size_of::<ExtendedPoolState>(), 1152);
    assert_eq!(align_of::<ExtendedPoolState>(), 8);
    assert_eq!(offset_of!(ExtendedPoolState, base), 0);
    assert_eq!(offset_of!(ExtendedPoolState, twap), 512);
    assert_eq!(offset_of!(ExtendedPoolState, twap.observation_index), 512);
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.observation_cardinality),
        514
    );
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.max_tick_delta_per_slot),
        516
    );
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.min_observation_interval_sec),
        520
    );
    assert_eq!(offset_of!(ExtendedPoolState, twap.last_truncated_tick), 524);
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.last_observation_timestamp),
        528
    );
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.last_observation_slot),
        536
    );
    assert_eq!(offset_of!(ExtendedPoolState, twap.last_sqrt_price_x64), 544);
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.cumulative_tick_accumulator),
        560
    );
    assert_eq!(
        offset_of!(ExtendedPoolState, twap.cumulative_liquidity_x64),
        576
    );
    assert_eq!(offset_of!(ExtendedPoolState, twap.twap_reserved), 592);
    assert_eq!(offset_of!(ExtendedPoolState, twap.observations), 640);
}

#[test]
fn amm_config_and_lp_escrow_256_byte_offsets_match_spec_table() {
    assert_eq!(size_of::<AmmConfig>(), 256);
    assert_eq!(align_of::<AmmConfig>(), 8);
    assert_eq!(offset_of!(AmmConfig, discriminator), 0);
    assert_eq!(offset_of!(AmmConfig, index), 8);
    assert_eq!(offset_of!(AmmConfig, bump), 10);
    assert_eq!(offset_of!(AmmConfig, disable_create_pool), 11);
    assert_eq!(offset_of!(AmmConfig, version_and_flags), 12);
    assert_eq!(offset_of!(AmmConfig, trade_fee_rate), 16);
    assert_eq!(offset_of!(AmmConfig, protocol_fee_rate), 20);
    assert_eq!(offset_of!(AmmConfig, fund_fee_rate), 24);
    assert_eq!(offset_of!(AmmConfig, default_creator_fee_rate), 28);
    assert_eq!(offset_of!(AmmConfig, referral_carveout_rate), 32);
    assert_eq!(offset_of!(AmmConfig, curve_support_mask), 36);
    assert_eq!(offset_of!(AmmConfig, create_pool_fee_lamports), 40);
    assert_eq!(offset_of!(AmmConfig, ops_authority), 48);
    assert_eq!(offset_of!(AmmConfig, protocol_fee_recipient), 80);
    assert_eq!(offset_of!(AmmConfig, fund_fee_recipient), 112);
    assert_eq!(offset_of!(AmmConfig, emergency_pause_authority), 144);
    assert_eq!(offset_of!(AmmConfig, reserved), 176);

    assert_eq!(size_of::<LpEscrowState>(), 256);
    assert_eq!(align_of::<LpEscrowState>(), 8);
    assert_eq!(offset_of!(LpEscrowState, discriminator), 0);
    assert_eq!(offset_of!(LpEscrowState, pool_state), 8);
    assert_eq!(offset_of!(LpEscrowState, fee_key_mint), 40);
    assert_eq!(offset_of!(LpEscrowState, escrow_lp_vault), 72);
    assert_eq!(offset_of!(LpEscrowState, vesting_beneficiary), 104);
    assert_eq!(offset_of!(LpEscrowState, lock_mode), 136);
    assert_eq!(offset_of!(LpEscrowState, bump), 137);
    assert_eq!(offset_of!(LpEscrowState, vault_bump), 138);
    assert_eq!(offset_of!(LpEscrowState, version), 139);
    assert_eq!(offset_of!(LpEscrowState, flags), 140);
    assert_eq!(offset_of!(LpEscrowState, initial_locked_lp), 144);
    assert_eq!(offset_of!(LpEscrowState, current_locked_lp), 152);
    assert_eq!(offset_of!(LpEscrowState, unlocked_vested_lp), 160);
    assert_eq!(offset_of!(LpEscrowState, start_timestamp), 168);
    assert_eq!(offset_of!(LpEscrowState, cliff_timestamp), 176);
    assert_eq!(offset_of!(LpEscrowState, end_timestamp), 184);
    assert_eq!(offset_of!(LpEscrowState, locked_sqrt_k_principal), 192);
    assert_eq!(offset_of!(LpEscrowState, fee_growth_checkpoint_0_x64), 208);
    assert_eq!(offset_of!(LpEscrowState, fee_growth_checkpoint_1_x64), 224);
    assert_eq!(offset_of!(LpEscrowState, claimed_fees_token_0), 240);
    assert_eq!(offset_of!(LpEscrowState, claimed_fees_token_1), 248);
}

#[test]
fn tier2_registry_pda_128_byte_offsets_match_token_2022_matrix() {
    assert_eq!(size_of::<SupportMintBadge>(), 128);
    assert_eq!(align_of::<SupportMintBadge>(), 8);
    assert_eq!(offset_of!(SupportMintBadge, discriminator), 0);
    assert_eq!(offset_of!(SupportMintBadge, mint), 8);
    assert_eq!(offset_of!(SupportMintBadge, approved_by), 40);
    assert_eq!(offset_of!(SupportMintBadge, bump), 72);
    assert_eq!(offset_of!(SupportMintBadge, status), 73);
    assert_eq!(offset_of!(SupportMintBadge, risk_tier), 74);
    assert_eq!(offset_of!(SupportMintBadge, version), 75);
    assert_eq!(offset_of!(SupportMintBadge, approved_extensions_mask), 76);
    assert_eq!(offset_of!(SupportMintBadge, approved_at), 80);
    assert_eq!(offset_of!(SupportMintBadge, updated_at), 88);
    assert_eq!(offset_of!(SupportMintBadge, reserved), 96);

    assert_eq!(size_of::<VerifiedHookRegistryEntry>(), 128);
    assert_eq!(align_of::<VerifiedHookRegistryEntry>(), 8);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, discriminator), 0);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, hook_program_id), 8);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, approved_by), 40);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, bump), 72);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, status), 73);
    assert_eq!(
        offset_of!(VerifiedHookRegistryEntry, allow_default_routing),
        74
    );
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, version), 75);
    assert_eq!(
        offset_of!(VerifiedHookRegistryEntry, max_hook_cu_budget),
        76
    );
    assert_eq!(
        offset_of!(VerifiedHookRegistryEntry, max_extra_accounts),
        80
    );
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, flags), 84);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, approved_at), 88);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, updated_at), 96);
    assert_eq!(offset_of!(VerifiedHookRegistryEntry, reserved), 104);
}

// ── 4. Zero-Copy `from_bytes` / `from_bytes_mut` Safety & Rejection Guards ───

#[test]
fn zero_copy_casts_enforce_alignment_length_discriminator_version_and_twap() {
    // Lean 512B PoolState lifecycle
    let mut lean_buf = AlignedBuf::<512>::zeroed();
    {
        let (pool, twap) = PoolState::init_uninitialized_mut(&mut lean_buf.0).unwrap();
        assert!(twap.is_none());
        assert_eq!(pool.discriminator, POOL_STATE_DISCRIMINATOR);
        assert_eq!(pool.version, POOL_STATE_VERSION);
        assert_eq!(pool.has_twap, 0);
        pool.trade_fee_rate = 2_500;
        pool.fee_growth_global_0_x64 = U128Le::from_u128((7u128 << 64) | 99);
    }
    // Re-init on initialized account must fail closed
    assert_eq!(
        PoolState::init_uninitialized_mut(&mut lean_buf.0),
        Err(AbiError::AccountAlreadyInitialized)
    );
    let pool_ref = PoolState::from_bytes(&lean_buf.0).unwrap();
    assert_eq!(pool_ref.trade_fee_rate, 2_500);
    assert_eq!(
        pool_ref.fee_growth_global_0_x64.to_u128(),
        (7u128 << 64) | 99
    );

    // Unaligned pointer rejection (offset by +1 byte inside an aligned 520B buffer)
    let mut unaligned_buf = AlignedBuf::<520>::zeroed();
    unaligned_buf.0[1..513].copy_from_slice(&lean_buf.0);
    assert_eq!(
        PoolState::from_bytes(&unaligned_buf.0[1..513]),
        Err(AbiError::UnalignedPointer)
    );

    // Wrong length rejection
    assert_eq!(
        PoolState::from_bytes(&lean_buf.0[..511]),
        Err(AbiError::InvalidLength {
            expected: 512,
            actual: 511
        })
    );

    // has_twap mismatch on 512B buffer
    lean_buf.0[307] = 1;
    assert_eq!(
        PoolState::from_bytes(&lean_buf.0),
        Err(AbiError::InvalidTwapFlag {
            has_twap: 1,
            data_len: 512
        })
    );
    lean_buf.0[307] = 0;

    // Unsupported schema version rejection
    lean_buf.0[309] = 2;
    assert_eq!(
        PoolState::from_bytes(&lean_buf.0),
        Err(AbiError::UnsupportedAccountVersion {
            found: 2,
            min_supported: 1,
            max_supported: 1
        })
    );
    lean_buf.0[309] = 1;

    // Invalid reentrancy_lock (> 1) rejection (AR-M1-009)
    lean_buf.0[308] = 2;
    assert_eq!(
        PoolState::from_bytes(&lean_buf.0),
        Err(AbiError::InvalidFieldValue {
            field: "reentrancy_lock",
            value: 2
        })
    );
    lean_buf.0[308] = 0;

    // Bad discriminator rejection
    lean_buf.0[0] ^= 0xFF;
    assert_eq!(
        PoolState::from_bytes(&lean_buf.0),
        Err(AbiError::InvalidAccountDiscriminator)
    );
    assert_eq!(
        AbiError::InvalidAccountDiscriminator.to_protocol_error(),
        ProtocolError::InvalidAccountDiscriminator
    );

    // Extended 1,152B PoolState + TwapExtension lifecycle
    let mut ext_buf = AlignedBuf::<1152>::zeroed();
    {
        let (pool, twap_opt) = PoolState::init_uninitialized_mut(&mut ext_buf.0).unwrap();
        assert_eq!(pool.has_twap, 1);
        let twap = twap_opt.expect("twap present on 1152B pool");
        twap.observation_cardinality = 16;
        twap.max_tick_delta_per_slot = 2_000;
        twap.observations[15].block_timestamp = 1_795_000_000;
        twap.observations[15].slot = 400_123_456;
        twap.observations[15].tick_cumulative = I128Le::from_i128(-987_654_321_000_i128);
    }
    let ext_ref = ExtendedPoolState::from_bytes(&ext_buf.0).unwrap();
    assert_eq!(ext_ref.base.has_twap, 1);
    assert_eq!(ext_ref.twap.observation_cardinality, 16);
    assert_eq!(
        ext_ref.twap.observations[15].tick_cumulative.to_i128(),
        -987_654_321_000_i128
    );

    // AmmConfig, LpEscrowState, SupportMintBadge, VerifiedHookRegistryEntry casts
    let mut cfg_buf = AlignedBuf::<256>::zeroed();
    {
        let cfg = AmmConfig::init_uninitialized_mut(&mut cfg_buf.0).unwrap();
        cfg.index = 7;
        cfg.trade_fee_rate = 2_500;
        assert_eq!(cfg.version(), 1);
        assert_eq!(cfg.flags(), 0);
        assert!(!cfg.has_legacy_spl_ptoken_withdraw_excess());
        assert_eq!(CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED, 1 << 0);
        cfg.version_and_flags |= CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED << 8;
        assert_eq!(cfg.version(), 1);
        assert_eq!(cfg.flags(), CONFIG_FLAG_LEGACY_SPL_PTOKEN_ENABLED);
        assert!(cfg.has_legacy_spl_ptoken_withdraw_excess());
    }
    assert_eq!(AmmConfig::from_bytes(&cfg_buf.0).unwrap().index, 7);
    assert!(AmmConfig::from_bytes(&cfg_buf.0)
        .unwrap()
        .has_legacy_spl_ptoken_withdraw_excess());

    let mut escrow_buf = AlignedBuf::<256>::zeroed();
    {
        let escrow = LpEscrowState::init_uninitialized_mut(&mut escrow_buf.0).unwrap();
        escrow.initial_locked_lp = 1_000_000;
        escrow.locked_sqrt_k_principal = U128Le::from_u128(500_000);
        // Legacy v1 BothTokens format (flags == 0) never credits locked_sqrt_k_principal as fees.
        assert_eq!(LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES, 1 << 0);
        assert!(!escrow.has_both_tokens_pending_fees_layout());
        assert_eq!(escrow.pending_both_tokens_fees(), (0, 0));
        escrow.locked_sqrt_k_principal = U128Le([123, 456]);
        assert_eq!(escrow.pending_both_tokens_fees(), (0, 0));
    }
    let legacy_escrow = LpEscrowState::from_bytes(&escrow_buf.0).unwrap();
    assert_eq!(legacy_escrow.initial_locked_lp, 1_000_000);
    assert_eq!(legacy_escrow.flags, 0);
    assert!(!legacy_escrow.has_both_tokens_pending_fees_layout());
    assert_eq!(legacy_escrow.pending_both_tokens_fees(), (0, 0));

    {
        let escrow = LpEscrowState::from_bytes_mut(&mut escrow_buf.0).unwrap();
        escrow.set_pending_both_tokens_fees(77, 88);
    }
    let upgraded_escrow = LpEscrowState::from_bytes(&escrow_buf.0).unwrap();
    assert_eq!(
        upgraded_escrow.flags,
        LP_ESCROW_FLAG_BOTH_TOKENS_PENDING_FEES
    );
    assert!(upgraded_escrow.has_both_tokens_pending_fees_layout());
    assert_eq!(upgraded_escrow.pending_both_tokens_fees(), (77, 88));

    let mut badge_buf = AlignedBuf::<128>::zeroed();
    {
        let badge = SupportMintBadge::init_uninitialized_mut(&mut badge_buf.0).unwrap();
        badge.status = support_mint_badge::STATUS_ACTIVE;
    }
    assert_eq!(
        SupportMintBadge::from_bytes(&badge_buf.0).unwrap().status,
        support_mint_badge::STATUS_ACTIVE
    );

    let mut hook_buf = AlignedBuf::<128>::zeroed();
    {
        let hook = VerifiedHookRegistryEntry::init_uninitialized_mut(&mut hook_buf.0).unwrap();
        hook.status = verified_hook_registry::STATUS_VERIFIED;
        hook.max_extra_accounts = 12;
    }
    assert_eq!(
        VerifiedHookRegistryEntry::from_bytes(&hook_buf.0)
            .unwrap()
            .max_extra_accounts,
        12
    );
}

// ── 5. Sovereign Exit `PoolStatus` Truth Table & Governance Authorization ────

#[test]
fn pool_status_sovereign_exit_and_governance_authorization_across_all_u8() {
    // Normal unrestricted status (`0x00`)
    let normal = PoolStatus::NORMAL;
    assert_eq!(normal.check_deposit(), Ok(()));
    assert_eq!(normal.check_withdraw(), Ok(()));
    assert_eq!(normal.check_swap(), Ok(()));
    assert_eq!(normal.check_zap_in(), Ok(()));
    assert_eq!(normal.check_zap_out(), Ok(()));
    assert_eq!(normal.check_lock_lp(), Ok(()));
    assert_eq!(normal.check_claim_locked_fee(), Ok(()));
    assert_eq!(normal.check_unlock_vested_lp(), Ok(()));
    assert_eq!(normal.check_collect_excess_lamports(), Ok(()));

    // Emergency withdraw-only (`0x08`) — Sovereign Exit Invariant (`SPEC.md` §3.1, §3.2)
    let emergency = PoolStatus::EMERGENCY;
    assert_eq!(emergency.check_withdraw(), Ok(()));
    assert_eq!(emergency.check_unlock_vested_lp(), Ok(()));
    assert_eq!(emergency.check_collect_excess_lamports(), Ok(()));
    assert_eq!(emergency.check_claim_locked_fee_with_mode(false), Ok(()));
    assert_eq!(
        emergency.check_claim_locked_fee(),
        Err(ProtocolError::PoolEmergencyModeActive)
    );
    assert_eq!(
        emergency.check_claim_locked_fee_with_mode(true),
        Err(ProtocolError::PoolEmergencyModeActive)
    );
    assert_eq!(
        emergency.check_deposit(),
        Err(ProtocolError::PoolDepositsDisabled)
    );
    assert_eq!(
        emergency.check_swap(),
        Err(ProtocolError::PoolSwapsDisabled)
    );
    assert_eq!(
        emergency.check_zap_in(),
        Err(ProtocolError::PoolSwapsDisabled)
    );
    assert_eq!(
        emergency.check_zap_out(),
        Err(ProtocolError::PoolSwapsDisabled)
    );
    assert_eq!(
        emergency.check_lock_lp(),
        Err(ProtocolError::PoolEmergencyModeActive)
    );

    // Even if raw bit 1 (`0x02`) + bit 3 (`0x08`) = `0x0A` were present in storage,
    // `EMERGENCY_WITHDRAW_ONLY` overrides `DISABLE_WITHDRAW` for proportional `Withdraw`!
    let synthetic_0x0a = PoolStatus::from_raw(EMERGENCY_WITHDRAW_ONLY | DISABLE_WITHDRAW).unwrap();
    assert!(synthetic_0x0a.can_withdraw());
    assert_eq!(synthetic_0x0a.check_withdraw(), Ok(()));
    assert_eq!(synthetic_0x0a.check_unlock_vested_lp(), Ok(()));

    // Under `DISABLE_DEPOSIT | DISABLE_WITHDRAW | DISABLE_SWAP` (`0x07`, timelocked governance pause),
    // `Withdraw` is disabled (`6014`), while `UnlockVestedLp` and `ClaimLockedFee` remain permitted.
    let paused_0x07 =
        PoolStatus::from_raw(DISABLE_DEPOSIT | DISABLE_WITHDRAW | DISABLE_SWAP).unwrap();
    assert_eq!(
        paused_0x07.check_withdraw(),
        Err(ProtocolError::PoolWithdrawalsDisabled)
    );
    assert_eq!(paused_0x07.check_unlock_vested_lp(), Ok(()));
    assert_eq!(paused_0x07.check_claim_locked_fee(), Ok(()));

    // Exhaustive sweep over all 256 u8 values
    for raw in 0u8..=255u8 {
        if raw > VALID_STATUS_MASK {
            assert_eq!(
                PoolStatus::from_raw(raw),
                Err(ProtocolError::InvalidPoolStatusBits)
            );
            assert_eq!(
                PoolStatus::validate_ops_transition(raw),
                Err(ProtocolError::InvalidPoolStatusBits)
            );
            assert_eq!(
                PoolStatus::validate_upgrade_authority_transition(raw),
                Err(ProtocolError::InvalidPoolStatusBits)
            );
        } else {
            // Untimelocked Ops Multisig can NEVER set `DISABLE_WITHDRAW` (`0x02`)
            if (raw & DISABLE_WITHDRAW) != 0 {
                assert_eq!(
                    PoolStatus::validate_ops_transition(raw),
                    Err(ProtocolError::InvalidPoolStatusBits)
                );
            } else {
                assert!(PoolStatus::validate_ops_transition(raw).is_ok());
            }

            // Cold Upgrade Multisig cannot combine `EMERGENCY_WITHDRAW_ONLY` (`0x08`) with `DISABLE_WITHDRAW` (`0x02`)
            if (raw & EMERGENCY_WITHDRAW_ONLY) != 0 && (raw & DISABLE_WITHDRAW) != 0 {
                assert_eq!(
                    PoolStatus::validate_upgrade_authority_transition(raw),
                    Err(ProtocolError::InvalidPoolStatusBits)
                );
            } else {
                assert!(PoolStatus::validate_upgrade_authority_transition(raw).is_ok());
            }
        }
    }
}

// ── 6. Canonical Mint Sorting & PDA Seeds (`SPEC.md` §4.1, §4.2) ─────────────

#[test]
fn canonical_mint_sorting_and_pda_seeds() {
    let mint_lo = pubkey_fill(0x10);
    let mint_hi = pubkey_fill(0x20);

    assert!(is_canonical_mint_order(&mint_lo, &mint_hi));
    assert!(!is_canonical_mint_order(&mint_hi, &mint_lo));
    assert!(!is_canonical_mint_order(&mint_lo, &mint_lo));

    assert_eq!(validate_canonical_mint_order(&mint_lo, &mint_hi), Ok(()));
    assert_eq!(
        validate_canonical_mint_order(&mint_lo, &mint_lo),
        Err(ProtocolError::IdenticalTokenMints)
    );
    assert_eq!(
        validate_canonical_mint_order(&mint_hi, &mint_lo),
        Err(ProtocolError::NonCanonicalMintOrder)
    );

    assert_eq!(
        sort_canonical_mints(mint_lo, mint_hi),
        Ok((mint_lo, mint_hi, false))
    );
    assert_eq!(
        sort_canonical_mints(mint_hi, mint_lo),
        Ok((mint_lo, mint_hi, true))
    );
    assert_eq!(
        sort_canonical_mints(mint_lo, mint_lo),
        Err(ProtocolError::IdenticalTokenMints)
    );

    let cfg_key = pubkey_fill(0xAA);
    let seeds = PoolPdaSeeds::new(0, cfg_key, mint_lo, mint_hi, 3).unwrap();
    let slices = seeds.as_slices();
    assert_eq!(slices[0], b"pool");
    assert_eq!(slices[1], &[0u8]);
    assert_eq!(slices[2], &cfg_key);
    assert_eq!(slices[3], &mint_lo);
    assert_eq!(slices[4], &mint_hi);
    assert_eq!(slices[5], &3u16.to_le_bytes());

    assert_eq!(POOL_SEED, b"pool");
    assert_eq!(AMM_CONFIG_SEED, b"amm_config");
    assert_eq!(POOL_AUTHORITY_SEED, b"pool_authority");
    assert_eq!(POOL_VAULT_SEED, b"pool_vault");
    assert_eq!(POOL_LP_MINT_SEED, b"pool_lp_mint");
    assert_eq!(LP_ESCROW_SEED, b"lp_escrow");
    assert_eq!(LP_ESCROW_VAULT_SEED, b"lp_escrow_vault");
    assert_eq!(EVENT_AUTHORITY_SEED, b"__event_authority");
    assert_eq!(SUPPORT_MINT_SEED, b"support_mint");
    assert_eq!(VERIFIED_HOOK_SEED, b"verified_hook");
    assert_eq!(EXTRA_ACCOUNT_METAS_SEED, b"extra-account-metas");
}

// ── 7. Versioned Phase 1 Instructions (`0x00..=0x0F`, `SPEC.md` §5) ──────────

#[test]
fn all_16_phase1_instructions_roundtrip_on_unaligned_slices_and_reject_bad_padding() {
    // Helper verifying unaligned decode (+1 byte offset) and non-zero padding rejection
    fn assert_unaligned_roundtrip<T: PartialEq + core::fmt::Debug>(
        encoded: &[u8],
        expected: &T,
        decode_fn: fn(&[u8]) -> Result<T, AbiError>,
        padding_byte_idx: usize,
    ) {
        let mut unaligned = vec![0xFFu8; encoded.len() + 3];
        unaligned[1..1 + encoded.len()].copy_from_slice(encoded);
        let decoded = decode_fn(&unaligned[1..1 + encoded.len()]).unwrap();
        assert_eq!(&decoded, expected);

        let mut dirty = encoded.to_vec();
        dirty[padding_byte_idx] = 1;
        assert_eq!(decode_fn(&dirty), Err(AbiError::NonZeroPaddingOrReserved));
    }

    // 0x00 Initialize (40B)
    let ix0 = InitializeIx::new(
        0,
        0,
        3,
        1,
        2,
        3,
        0,
        42,
        5_000,
        100_000_000,
        200_000_000,
        1_800_000_000,
    );
    let b0 = ix0.encode();
    assert_eq!(b0.len(), 40);
    assert_unaligned_roundtrip(&b0, &ix0, InitializeIx::decode, 10);
    assert_eq!(decode_instruction(&b0), Ok(AmmInstruction::Initialize(ix0)));

    // 0x01 Deposit (32B)
    let ix1 = DepositIx::new(50_000, 100_001, 200_002, 0, 0);
    let b1 = ix1.encode();
    assert_eq!(b1.len(), 32);
    assert_unaligned_roundtrip(&b1, &ix1, DepositIx::decode, 3);
    assert_eq!(decode_instruction(&b1), Ok(AmmInstruction::Deposit(ix1)));

    // 0x02 Withdraw (32B)
    let ix2 = WithdrawIx::new(25_000, 49_999, 99_999, 1, 2);
    let b2 = ix2.encode();
    assert_eq!(b2.len(), 32);
    assert_unaligned_roundtrip(&b2, &ix2, WithdrawIx::decode, 7);
    assert_eq!(decode_instruction(&b2), Ok(AmmInstruction::Withdraw(ix2)));

    // 0x03 SwapBaseIn (24B)
    let ix3 = SwapBaseInIx::new(1_000_000, 950_000, 1, 3, 0);
    let b3 = ix3.encode();
    assert_eq!(b3.len(), 24);
    assert_unaligned_roundtrip(&b3, &ix3, SwapBaseInIx::decode, 4);
    assert_eq!(decode_instruction(&b3), Ok(AmmInstruction::SwapBaseIn(ix3)));

    // 0x04 SwapBaseOut (24B)
    let ix4 = SwapBaseOutIx::new(1_050_000, 1_000_000, 0, 0, 4);
    let b4 = ix4.encode();
    assert_eq!(b4.len(), 24);
    assert_unaligned_roundtrip(&b4, &ix4, SwapBaseOutIx::decode, 7);
    assert_eq!(
        decode_instruction(&b4),
        Ok(AmmInstruction::SwapBaseOut(ix4))
    );

    // 0x05 ZapIn (24B)
    let ix5 = ZapInIx::new(1, 10_000_000_000, 477_950_000);
    let b5 = ix5.encode();
    assert_eq!(b5.len(), 24);
    assert_unaligned_roundtrip(&b5, &ix5, ZapInIx::decode, 2);
    assert_eq!(decode_instruction(&b5), Ok(AmmInstruction::ZapIn(ix5)));

    // 0x06 ZapOut (24B)
    let ix6 = ZapOutIx::new(0, 477_950_000, 9_500_000_000);
    let b6 = ix6.encode();
    assert_eq!(b6.len(), 24);
    assert_unaligned_roundtrip(&b6, &ix6, ZapOutIx::decode, 7);
    assert_eq!(decode_instruction(&b6), Ok(AmmInstruction::ZapOut(ix6)));

    // 0x07 LockLp (64B)
    let ix7 = LockLpIx::new(
        1,
        5_000_000,
        1_800_000_000,
        1_830_000_000,
        pubkey_fill(0x55),
    );
    let b7 = ix7.encode();
    assert_eq!(b7.len(), 64);
    assert_unaligned_roundtrip(&b7, &ix7, LockLpIx::decode, 5);
    assert_eq!(decode_instruction(&b7), Ok(AmmInstruction::LockLp(ix7)));

    // 0x08 ClaimLockedFee (16B)
    let ix8 = ClaimLockedFeeIx::new(u64::MAX, 0, 2);
    let b8 = ix8.encode();
    assert_eq!(b8.len(), 16);
    assert_unaligned_roundtrip(&b8, &ix8, ClaimLockedFeeIx::decode, 3);
    assert_eq!(
        decode_instruction(&b8),
        Ok(AmmInstruction::ClaimLockedFee(ix8))
    );

    // 0x09 UnlockVestedLp (16B)
    let ix9 = UnlockVestedLpIx::new(u64::MAX);
    let b9 = ix9.encode();
    assert_eq!(b9.len(), 16);
    assert_unaligned_roundtrip(&b9, &ix9, UnlockVestedLpIx::decode, 1);
    assert_eq!(
        decode_instruction(&b9),
        Ok(AmmInstruction::UnlockVestedLp(ix9))
    );

    // 0x0A CollectExcessLamports (8B)
    let ix10 = CollectExcessLamportsIx::new(2);
    let b10 = ix10.encode();
    assert_eq!(b10.len(), 8);
    assert_unaligned_roundtrip(&b10, &ix10, CollectExcessLamportsIx::decode, 2);
    assert_eq!(
        decode_instruction(&b10),
        Ok(AmmInstruction::CollectExcessLamports(ix10))
    );

    // 0x0B UpdatePoolStatus (8B)
    let ix11 = UpdatePoolStatusIx::new(EMERGENCY_WITHDRAW_ONLY);
    let b11 = ix11.encode();
    assert_eq!(b11.len(), 8);
    assert_unaligned_roundtrip(&b11, &ix11, UpdatePoolStatusIx::decode, 7);
    assert_eq!(
        decode_instruction(&b11),
        Ok(AmmInstruction::UpdatePoolStatus(ix11))
    );

    // 0x0C InitializeAmmConfig (40B)
    let ix12 = InitializeAmmConfigIx::new(1, 0, 2_500, 120_000, 40_000, 10_000, 200_000, 0x01, 0);
    let b12 = ix12.encode();
    assert_eq!(b12.len(), 40);
    assert_unaligned_roundtrip(&b12, &ix12, InitializeAmmConfigIx::decode, 28);
    assert_eq!(
        decode_instruction(&b12),
        Ok(AmmInstruction::InitializeAmmConfig(ix12))
    );

    // 0x0D CollectProtocolAndFundFees (24B)
    let ix13 = CollectProtocolAndFundFeesIx::new(0, u64::MAX, u64::MAX, 0, 0);
    let b13 = ix13.encode();
    assert_eq!(b13.len(), 24);
    assert_unaligned_roundtrip(&b13, &ix13, CollectProtocolAndFundFeesIx::decode, 4);
    assert_eq!(
        decode_instruction(&b13),
        Ok(AmmInstruction::CollectProtocolAndFundFees(ix13))
    );

    // 0x0E CollectCreatorFeePermissionless (8B)
    let ix14 = CollectCreatorFeePermissionlessIx::new(1, 1);
    let b14 = ix14.encode();
    assert_eq!(b14.len(), 8);
    assert_unaligned_roundtrip(&b14, &ix14, CollectCreatorFeePermissionlessIx::decode, 3);
    assert_eq!(
        decode_instruction(&b14),
        Ok(AmmInstruction::CollectCreatorFeePermissionless(ix14))
    );

    // 0x0F CleanupUnactivatedPool (8B)
    let ix15 = CleanupUnactivatedPoolIx::new();
    let b15 = ix15.encode();
    assert_eq!(b15.len(), 8);
    assert_unaligned_roundtrip(&b15, &ix15, CleanupUnactivatedPoolIx::decode, 1);
    assert_eq!(
        decode_instruction(&b15),
        Ok(AmmInstruction::CleanupUnactivatedPool(ix15))
    );

    // Account length constants
    assert_eq!(instructions::ACCOUNTS_LEN_UPDATE_POOL_STATUS, 5);
    assert_eq!(instructions::ACCOUNTS_LEN_INITIALIZE_AMM_CONFIG, 10);
    assert_eq!(instructions::ACCOUNTS_LEN_CLEANUP_UNACTIVATED_POOL, 10);

    // Unknown opcode -> InvalidInstructionDiscriminant (6000)
    assert_eq!(
        decode_instruction(&[0x7F]),
        Err(AbiError::InvalidInstructionDiscriminant(0x7F))
    );
    assert_eq!(
        AbiError::InvalidInstructionDiscriminant(0x7F).to_protocol_error(),
        ProtocolError::InvalidInstructionDiscriminant
    );
}

// ── 8. Self-CPI `emit_cpi!` Events (`EVENTS.md` §1–§3) ───────────────────────

#[test]
fn all_8_self_cpi_events_match_wire_sizes_offsets_and_anti_spoofing_guard() {
    // Verify anti-spoofing signer guard (`EVENTS.md` §1.3)
    let expected_auth = pubkey_fill(0xE0);
    let spoofed_auth = pubkey_fill(0xE1);
    assert_eq!(
        verify_event_authority_signer(&expected_auth, &expected_auth, true),
        Ok(())
    );
    assert_eq!(
        verify_event_authority_signer(&expected_auth, &expected_auth, false),
        Err(ProtocolError::UnauthorizedEventEmission)
    );
    assert_eq!(
        verify_event_authority_signer(&spoofed_auth, &expected_auth, true),
        Err(ProtocolError::UnauthorizedEventEmission)
    );

    // Offset spot-checks on #[repr(C)] event payload structs
    assert_eq!(offset_of!(InitializeEvent, pool_nonce), 272);
    assert_eq!(offset_of!(InitializeEvent, reserved), 274);
    assert_eq!(offset_of!(DepositEvent, slot), 152);
    assert_eq!(offset_of!(WithdrawEvent, slot), 152);
    assert_eq!(offset_of!(SwapEvent, direction), 216);
    assert_eq!(offset_of!(SwapEvent, reserved), 219);
    assert_eq!(offset_of!(ZapEvent, zap_direction), 176);
    assert_eq!(offset_of!(ZapEvent, reserved), 178);
    assert_eq!(offset_of!(LpLockEvent, action), 184);
    assert_eq!(offset_of!(LpLockEvent, reserved), 186);
    assert_eq!(offset_of!(FeeClaimEvent, claim_kind), 168);
    assert_eq!(offset_of!(FeeClaimEvent, reserved), 169);
    assert_eq!(offset_of!(ExcessLamportsSweptEvent, account_shape), 128);
    assert_eq!(offset_of!(ExcessLamportsSweptEvent, reserved), 129);

    // 1. InitializeEvent (280B payload / 296B wire)
    let ev_init = InitializeEvent {
        pool_state: pubkey_fill(1),
        amm_config: pubkey_fill(2),
        pool_creator: pubkey_fill(3),
        token_0_mint: pubkey_fill(4),
        token_1_mint: pubkey_fill(5),
        lp_mint: pubkey_fill(6),
        init_amount_0: 10_000_000,
        init_amount_1: 20_000_000,
        lp_minted_to_creator: 14_141_135,
        locked_minimum_lp: 1_000,
        open_time: 1_795_000_000,
        timestamp: 1_795_000_000,
        slot: 410_000_001,
        trade_fee_rate: 2_500,
        protocol_fee_rate: 120_000,
        fund_fee_rate: 40_000,
        creator_fee_rate: 5_000,
        curve_type: 0,
        addressing_mode: 1,
        mint_0_decimals: 6,
        mint_1_decimals: 9,
        token_program_flags: 0x0C,
        fee_mode: 0,
        fee_collection_mode: 3,
        has_twap: 1,
        pool_nonce: 0,
        reserved: [0; 6],
    };
    let w_init = ev_init.encode_wire();
    assert_eq!(w_init.len(), 296);
    assert_eq!(decode_cpi_event(&w_init), Ok(AmmEvent::Initialize(ev_init)));
    assert_eq!(
        decode_instruction(&w_init),
        Ok(AmmInstruction::SelfCpiEvent(&w_init))
    );

    // 2. DepositEvent (160B payload / 176B wire)
    let ev_dep = DepositEvent {
        pool_state: pubkey_fill(10),
        depositor: pubkey_fill(11),
        gross_amount_0_in: 1_020,
        gross_amount_1_in: 2_040,
        net_amount_0_received: 1_000,
        net_amount_1_received: 2_000,
        lp_tokens_minted: 1_414,
        post_reserve_0: 101_000,
        post_reserve_1: 202_000,
        post_lp_supply: 142_835,
        transfer_fee_0: 20,
        transfer_fee_1: 40,
        timestamp: 1_795_000_010,
        slot: 410_000_050,
    };
    let w_dep = ev_dep.encode_wire();
    assert_eq!(w_dep.len(), 176);
    assert_eq!(decode_cpi_event(&w_dep), Ok(AmmEvent::Deposit(ev_dep)));

    // 3. WithdrawEvent (160B payload / 176B wire)
    let ev_wd = WithdrawEvent {
        pool_state: pubkey_fill(20),
        withdrawer: pubkey_fill(21),
        lp_tokens_burned: 1_000,
        gross_amount_0_out: 700,
        gross_amount_1_out: 1_400,
        net_amount_0_received: 686,
        net_amount_1_received: 1_372,
        post_reserve_0: 100_300,
        post_reserve_1: 200_600,
        post_lp_supply: 141_835,
        transfer_fee_0: 14,
        transfer_fee_1: 28,
        timestamp: 1_795_000_020,
        slot: 410_000_100,
    };
    let w_wd = ev_wd.encode_wire();
    assert_eq!(w_wd.len(), 176);
    assert_eq!(decode_cpi_event(&w_wd), Ok(AmmEvent::Withdraw(ev_wd)));

    // 4. SwapEvent (224B payload / 240B wire)
    let ev_swap = SwapEvent {
        pool_state: pubkey_fill(30),
        trader: pubkey_fill(31),
        referral_host: pubkey_fill(32),
        gross_amount_in: 10_000,
        net_amount_in: 9_800,
        gross_amount_out: 19_000,
        net_amount_out: 18_620,
        trade_fee: 25,
        protocol_fee: 3,
        fund_fee: 1,
        creator_fee: 5,
        referral_fee: 1,
        inbound_transfer_fee: 200,
        outbound_transfer_fee: 380,
        post_reserve_0: 110_090,
        post_reserve_1: 181_600,
        timestamp: 1_795_000_030,
        slot: 410_000_150,
        direction: 0,
        exact_mode: 0,
        fee_token_side: 0,
        reserved: [0; 5],
    };
    let w_swap = ev_swap.encode_wire();
    assert_eq!(w_swap.len(), 240);
    // Test unaligned Yellowstone gRPC slice decoding (+3 byte offset)
    let mut unaligned_swap = vec![0u8; w_swap.len() + 5];
    unaligned_swap[3..3 + w_swap.len()].copy_from_slice(&w_swap);
    assert_eq!(
        decode_cpi_event(&unaligned_swap[3..3 + w_swap.len()]),
        Ok(AmmEvent::Swap(ev_swap))
    );

    // 5. ZapEvent (184B payload / 200B wire)
    let ev_zap = ZapEvent {
        pool_state: pubkey_fill(40),
        user: pubkey_fill(41),
        gross_token_amount: 10_000_000_000,
        net_token_amount: 9_800_000_000,
        virtual_swap_amount: 4_790_000_000,
        virtual_counterparty_amount: 4_560_000_000,
        lp_tokens_delta: 477_950_000,
        swap_fee_charged: 11_975_000,
        protocol_and_fund_fee: 1_916_000,
        creator_fee: 0,
        transfer_fee: 200_000_000,
        post_reserve_0: 109_800_000_000,
        post_reserve_1: 100_000_000_000,
        post_lp_supply: 10_477_950_000,
        timestamp: 1_795_000_040,
        slot: 410_000_200,
        zap_direction: 0,
        token_side: 0,
        reserved: [0; 6],
    };
    let w_zap = ev_zap.encode_wire();
    assert_eq!(w_zap.len(), 200);
    assert_eq!(decode_cpi_event(&w_zap), Ok(AmmEvent::Zap(ev_zap)));

    // 6. LpLockEvent (192B payload / 208B wire)
    let ev_lock = LpLockEvent {
        pool_state: pubkey_fill(50),
        lp_escrow: pubkey_fill(51),
        fee_key_mint: pubkey_fill(52),
        actor: pubkey_fill(53),
        lp_amount_delta: 5_000_000,
        remaining_locked_lp: 5_000_000,
        start_timestamp: 1_795_000_000,
        cliff_timestamp: i64::MAX,
        end_timestamp: i64::MAX,
        timestamp: 1_795_000_050,
        slot: 410_000_250,
        action: 0,
        lock_mode: 0,
        reserved: [0; 6],
    };
    let w_lock = ev_lock.encode_wire();
    assert_eq!(w_lock.len(), 208);
    assert_eq!(decode_cpi_event(&w_lock), Ok(AmmEvent::LpLock(ev_lock)));

    // 7. FeeClaimEvent (176B payload / 192B wire)
    let ev_claim = FeeClaimEvent {
        pool_state: pubkey_fill(60),
        claim_context: pubkey_fill(61),
        recipient: pubkey_fill(62),
        fee_key_mint: pubkey_fill(63),
        amount_0_claimed: 12_345,
        amount_1_claimed: 67_890,
        lp_fee_shares_burned: 420,
        timestamp: 1_795_000_060,
        slot: 410_000_300,
        claim_kind: 0,
        reserved: [0; 7],
    };
    let w_claim = ev_claim.encode_wire();
    assert_eq!(w_claim.len(), 192);
    assert_eq!(decode_cpi_event(&w_claim), Ok(AmmEvent::FeeClaim(ev_claim)));

    // 8. ExcessLamportsSweptEvent (136B payload / 152B wire)
    let ev_sweep = ExcessLamportsSweptEvent {
        target_account: pubkey_fill(70),
        pool_state: pubkey_fill(71),
        recipient: pubkey_fill(72),
        lamports_swept: 1_201_920,
        post_rent_minimum: 3_251_200,
        timestamp: 1_795_000_070,
        slot: 410_000_350,
        account_shape: 2,
        reserved: [0; 7],
    };
    let w_sweep = ev_sweep.encode_wire();
    assert_eq!(w_sweep.len(), 152);
    assert_eq!(
        decode_cpi_event(&w_sweep),
        Ok(AmmEvent::ExcessLamportsSwept(ev_sweep))
    );

    // Non-zero reserved byte must fail closed
    let mut dirty_sweep = w_sweep;
    dirty_sweep[151] = 1;
    assert_eq!(
        decode_cpi_event(&dirty_sweep),
        Err(AbiError::NonZeroPaddingOrReserved)
    );
}

#[test]
fn administrative_self_cpi_events_layout_offsets_roundtrip_and_reserved_guards() {
    // 9. PoolStatusUpdatedEvent (120B payload / 136B wire)
    assert_eq!(size_of::<PoolStatusUpdatedEvent>(), 120);
    assert_eq!(align_of::<PoolStatusUpdatedEvent>(), 8);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, pool_state), 0);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, amm_config), 32);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, authority), 64);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, timestamp), 96);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, slot), 104);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, old_status), 112);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, new_status), 113);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, authority_class), 114);
    assert_eq!(offset_of!(PoolStatusUpdatedEvent, reserved), 115);

    let ev_status = PoolStatusUpdatedEvent {
        pool_state: pubkey_fill(80),
        amm_config: pubkey_fill(81),
        authority: pubkey_fill(82),
        timestamp: 1_795_000_080,
        slot: 410_000_400,
        old_status: 0,
        new_status: EMERGENCY_WITHDRAW_ONLY,
        authority_class: 1,
        reserved: [0; 5],
    };
    let w_status = ev_status.encode_wire();
    assert_eq!(w_status.len(), 136);
    assert_eq!(
        decode_cpi_event(&w_status),
        Ok(AmmEvent::PoolStatusUpdated(ev_status))
    );
    assert_eq!(
        decode_instruction(&w_status),
        Ok(AmmInstruction::SelfCpiEvent(&w_status))
    );
    let mut unaligned_status = vec![0xAAu8; w_status.len() + 5];
    unaligned_status[3..3 + w_status.len()].copy_from_slice(&w_status);
    assert_eq!(
        decode_cpi_event(&unaligned_status[3..3 + w_status.len()]),
        Ok(AmmEvent::PoolStatusUpdated(ev_status))
    );
    let mut dirty_status = w_status;
    dirty_status[131] = 1;
    assert_eq!(
        decode_cpi_event(&dirty_status),
        Err(AbiError::NonZeroPaddingOrReserved)
    );

    // 10. AmmConfigInitializedEvent (248B payload / 264B wire)
    assert_eq!(size_of::<AmmConfigInitializedEvent>(), 248);
    assert_eq!(align_of::<AmmConfigInitializedEvent>(), 8);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, amm_config), 0);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, authority), 32);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, ops_authority), 64);
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, protocol_fee_recipient),
        96
    );
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, fund_fee_recipient),
        128
    );
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, emergency_pause_authority),
        160
    );
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, create_pool_fee_lamports),
        192
    );
    assert_eq!(offset_of!(AmmConfigInitializedEvent, timestamp), 200);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, slot), 208);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, trade_fee_rate), 216);
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, protocol_fee_rate),
        220
    );
    assert_eq!(offset_of!(AmmConfigInitializedEvent, fund_fee_rate), 224);
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, default_creator_fee_rate),
        228
    );
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, referral_carveout_rate),
        232
    );
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, curve_support_mask),
        236
    );
    assert_eq!(offset_of!(AmmConfigInitializedEvent, index), 240);
    assert_eq!(
        offset_of!(AmmConfigInitializedEvent, disable_create_pool),
        242
    );
    assert_eq!(offset_of!(AmmConfigInitializedEvent, authority_class), 243);
    assert_eq!(offset_of!(AmmConfigInitializedEvent, reserved), 244);

    let ev_cfg = AmmConfigInitializedEvent {
        amm_config: pubkey_fill(90),
        authority: pubkey_fill(91),
        ops_authority: pubkey_fill(92),
        protocol_fee_recipient: pubkey_fill(93),
        fund_fee_recipient: pubkey_fill(94),
        emergency_pause_authority: pubkey_fill(95),
        create_pool_fee_lamports: 0,
        timestamp: 1_795_000_090,
        slot: 410_000_450,
        trade_fee_rate: 2_500,
        protocol_fee_rate: 120_000,
        fund_fee_rate: 80_000,
        default_creator_fee_rate: 1_000,
        referral_carveout_rate: 200_000,
        curve_support_mask: 1,
        index: 42,
        disable_create_pool: 0,
        authority_class: 1,
        reserved: [0; 4],
    };
    let w_cfg = ev_cfg.encode_wire();
    assert_eq!(w_cfg.len(), 264);
    assert_eq!(
        decode_cpi_event(&w_cfg),
        Ok(AmmEvent::AmmConfigInitialized(ev_cfg))
    );
    assert_eq!(
        decode_instruction(&w_cfg),
        Ok(AmmInstruction::SelfCpiEvent(&w_cfg))
    );
    let mut unaligned_cfg = vec![0xBBu8; w_cfg.len() + 5];
    unaligned_cfg[2..2 + w_cfg.len()].copy_from_slice(&w_cfg);
    assert_eq!(
        decode_cpi_event(&unaligned_cfg[2..2 + w_cfg.len()]),
        Ok(AmmEvent::AmmConfigInitialized(ev_cfg))
    );
    let mut dirty_cfg = w_cfg;
    dirty_cfg[263] = 1;
    assert_eq!(
        decode_cpi_event(&dirty_cfg),
        Err(AbiError::NonZeroPaddingOrReserved)
    );

    // 11. PoolCleanedUpEvent (120B payload / 136B wire)
    assert_eq!(size_of::<PoolCleanedUpEvent>(), 120);
    assert_eq!(align_of::<PoolCleanedUpEvent>(), 8);
    assert_eq!(offset_of!(PoolCleanedUpEvent, pool_state), 0);
    assert_eq!(offset_of!(PoolCleanedUpEvent, pool_creator), 32);
    assert_eq!(offset_of!(PoolCleanedUpEvent, caller), 64);
    assert_eq!(offset_of!(PoolCleanedUpEvent, lamports_returned), 96);
    assert_eq!(offset_of!(PoolCleanedUpEvent, timestamp), 104);
    assert_eq!(offset_of!(PoolCleanedUpEvent, slot), 112);

    let ev_cleanup = PoolCleanedUpEvent {
        pool_state: pubkey_fill(100),
        pool_creator: pubkey_fill(101),
        caller: pubkey_fill(102),
        lamports_returned: 4_567_890,
        timestamp: 1_795_000_100,
        slot: 410_000_500,
    };
    let w_cleanup = ev_cleanup.encode_wire();
    assert_eq!(w_cleanup.len(), 136);
    assert_eq!(
        decode_cpi_event(&w_cleanup),
        Ok(AmmEvent::PoolCleanedUp(ev_cleanup))
    );
    assert_eq!(
        decode_instruction(&w_cleanup),
        Ok(AmmInstruction::SelfCpiEvent(&w_cleanup))
    );
    let mut unaligned_cleanup = vec![0xCCu8; w_cleanup.len() + 5];
    unaligned_cleanup[1..1 + w_cleanup.len()].copy_from_slice(&w_cleanup);
    assert_eq!(
        decode_cpi_event(&unaligned_cleanup[1..1 + w_cleanup.len()]),
        Ok(AmmEvent::PoolCleanedUp(ev_cleanup))
    );
}

// ── 9. Complete 53-Variant `ProtocolError` Registry (`TOKEN_2022_MATRIX.md` §5) ──

#[test]
fn all_53_protocol_errors_match_numeric_codes_hex_and_bijective_lookup() {
    assert_eq!(ProtocolError::ALL.len(), 53);

    let expected: &[(ProtocolError, u32, &str)] = &[
        (
            ProtocolError::InvalidInstructionDiscriminant,
            0x1770,
            "InvalidInstructionDiscriminant",
        ),
        (
            ProtocolError::InvalidAccountDiscriminator,
            0x1771,
            "InvalidAccountDiscriminator",
        ),
        (
            ProtocolError::InvalidAccountOwner,
            0x1772,
            "InvalidAccountOwner",
        ),
        (
            ProtocolError::InvalidPdaDerivation,
            0x1773,
            "InvalidPdaDerivation",
        ),
        (
            ProtocolError::IdenticalTokenMints,
            0x1774,
            "IdenticalTokenMints",
        ),
        (
            ProtocolError::NonCanonicalMintOrder,
            0x1775,
            "NonCanonicalMintOrder",
        ),
        (
            ProtocolError::OpenTimeTooFarInFuture,
            0x1776,
            "OpenTimeTooFarInFuture",
        ),
        (ProtocolError::PoolNotYetOpen, 0x1777, "PoolNotYetOpen"),
        (
            ProtocolError::MissingPoolKeypairSignature,
            0x1778,
            "MissingPoolKeypairSignature",
        ),
        (
            ProtocolError::UnauthorizedEventEmission,
            0x1779,
            "UnauthorizedEventEmission",
        ),
        (
            ProtocolError::UnauthorizedAuthority,
            0x177a,
            "UnauthorizedAuthority",
        ),
        (
            ProtocolError::PoolCreationDisabledOnConfig,
            0x177b,
            "PoolCreationDisabledOnConfig",
        ),
        (
            ProtocolError::InvalidPoolStatusBits,
            0x177c,
            "InvalidPoolStatusBits",
        ),
        (
            ProtocolError::PoolDepositsDisabled,
            0x177d,
            "PoolDepositsDisabled",
        ),
        (
            ProtocolError::PoolWithdrawalsDisabled,
            0x177e,
            "PoolWithdrawalsDisabled",
        ),
        (
            ProtocolError::PoolSwapsDisabled,
            0x177f,
            "PoolSwapsDisabled",
        ),
        (
            ProtocolError::PoolEmergencyModeActive,
            0x1780,
            "PoolEmergencyModeActive",
        ),
        (
            ProtocolError::InvalidFeeRateConfiguration,
            0x1781,
            "InvalidFeeRateConfiguration",
        ),
        (
            ProtocolError::PoolNotEmptyForCleanup,
            0x1782,
            "PoolNotEmptyForCleanup",
        ),
        (
            ProtocolError::InitLpAmountTooLess,
            0x1784,
            "InitLpAmountTooLess",
        ),
        (ProtocolError::ZeroAmount, 0x1785, "ZeroAmount"),
        (ProtocolError::MathOverflow, 0x1786, "MathOverflow"),
        (ProtocolError::DivisionByZero, 0x1787, "DivisionByZero"),
        (
            ProtocolError::FeeAccountingUnderflow,
            0x1788,
            "FeeAccountingUnderflow",
        ),
        (
            ProtocolError::InsufficientReserves,
            0x1789,
            "InsufficientReserves",
        ),
        (ProtocolError::SlippageExceeded, 0x178a, "SlippageExceeded"),
        (
            ProtocolError::InvariantViolation,
            0x178b,
            "InvariantViolation",
        ),
        (
            ProtocolError::VaultSolvencyViolation,
            0x178c,
            "VaultSolvencyViolation",
        ),
        (
            ProtocolError::TransferFeeCalculationOverflow,
            0x178d,
            "TransferFeeCalculationOverflow",
        ),
        (
            ProtocolError::MintNonTransferable,
            0x1798,
            "MintNonTransferable",
        ),
        (
            ProtocolError::MintConfidentialUnsupported,
            0x1799,
            "MintConfidentialUnsupported",
        ),
        (
            ProtocolError::InvalidTokenProgram,
            0x179a,
            "InvalidTokenProgram",
        ),
        (
            ProtocolError::UnapprovedTransferHook,
            0x179b,
            "UnapprovedTransferHook",
        ),
        (
            ProtocolError::MissingSupportMintBadge,
            0x179c,
            "MissingSupportMintBadge",
        ),
        (
            ProtocolError::RevokedSupportMintBadge,
            0x179d,
            "RevokedSupportMintBadge",
        ),
        (
            ProtocolError::VaultFrozenOrUnthawed,
            0x179e,
            "VaultFrozenOrUnthawed",
        ),
        (
            ProtocolError::MintCurrentlyPaused,
            0x179f,
            "MintCurrentlyPaused",
        ),
        (
            ProtocolError::ConflictingUiMultiplierExtensions,
            0x17a0,
            "ConflictingUiMultiplierExtensions",
        ),
        (
            ProtocolError::UnsupportedMintExtension,
            0x17a1,
            "UnsupportedMintExtension",
        ),
        (
            ProtocolError::MissingTransferHookExtraAccounts,
            0x17a2,
            "MissingTransferHookExtraAccounts",
        ),
        (
            ProtocolError::InvalidTransferHookAccountOrder,
            0x17a3,
            "InvalidTransferHookAccountOrder",
        ),
        (
            ProtocolError::VirtualZapDisabledOnHookPool,
            0x17a4,
            "VirtualZapDisabledOnHookPool",
        ),
        (
            ProtocolError::ReentrancyDetected,
            0x17a5,
            "ReentrancyDetected",
        ),
        (ProtocolError::CpiDepthExceeded, 0x17a6, "CpiDepthExceeded"),
        (
            ProtocolError::VaultImmutableOwnerMissing,
            0x17a7,
            "VaultImmutableOwnerMissing",
        ),
        (ProtocolError::LockIsPermanent, 0x17b6, "LockIsPermanent"),
        (
            ProtocolError::VestingCliffNotReached,
            0x17b7,
            "VestingCliffNotReached",
        ),
        (
            ProtocolError::InvalidVestingSchedule,
            0x17b8,
            "InvalidVestingSchedule",
        ),
        (
            ProtocolError::InvalidFeeKeyNftHolder,
            0x17b9,
            "InvalidFeeKeyNftHolder",
        ),
        (
            ProtocolError::TightRangePermanentLockForbidden,
            0x17ba,
            "TightRangePermanentLockForbidden",
        ),
        (
            ProtocolError::ZeroClaimableLockedFees,
            0x17bb,
            "ZeroClaimableLockedFees",
        ),
        (
            ProtocolError::NativeVaultRequiresSyncUnwrap,
            0x17bc,
            "NativeVaultRequiresSyncUnwrap",
        ),
        (
            ProtocolError::PostSweepRentInvariantFailed,
            0x17bd,
            "PostSweepRentInvariantFailed",
        ),
    ];

    assert_eq!(expected.len(), 53);
    for (i, &(variant, hex_code, ident)) in expected.iter().enumerate() {
        assert_eq!(ProtocolError::ALL[i], variant);
        assert_eq!(variant.code(), hex_code);
        assert_eq!(u32::from(variant), hex_code);
        assert_eq!(variant.name(), ident);
        assert_eq!(ProtocolError::from_code(hex_code), Some(variant));
    }
    // Reserved gaps must return None
    assert_eq!(ProtocolError::from_code(6019), None);
    assert_eq!(ProtocolError::from_code(6030), None);
    assert_eq!(ProtocolError::from_code(6056), None);
    assert_eq!(ProtocolError::from_code(6078), None);
}
