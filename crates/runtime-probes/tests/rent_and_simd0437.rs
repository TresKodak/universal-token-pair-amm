mod common;

use common::{
    create_account_ix, ix_get_account_data_size, ix_initialize_account3,
    ix_initialize_immutable_owner, ix_initialize_mint2, send_tx, setup_svm_with_probe_program,
    ACCOUNT_IMMUTABLE_OWNER_LEN, BASE_ACCOUNT_LEN, BASE_MINT_LEN, EXT_IMMUTABLE_OWNER,
    TOKEN_2022_ID,
};
use litesvm::LiteSVM;
use runtime_probes::OP_QUERY_RENT;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_rent::{Rent, ACCOUNT_STORAGE_OVERHEAD};
use solana_signer::Signer;

const POOL_STATE_LEAN_LEN: usize = 512;
const POOL_STATE_TWAP_LEN: usize = 1_152;

fn query_sbf_rent(
    svm: &mut LiteSVM,
    program_id: Address,
    payer: &Keypair,
    data_len: usize,
) -> (u64, f64, u64, u64) {
    let mut data = Vec::with_capacity(9);
    data.push(OP_QUERY_RENT);
    data.extend_from_slice(&(data_len as u64).to_le_bytes());

    svm.expire_blockhash();
    let ix = Instruction {
        program_id,
        accounts: vec![],
        data,
    };
    let meta = send_tx(svm, payer, &[], &[ix]);
    let ret = &meta.return_data.data;
    assert_eq!(ret.len(), 24, "OP_QUERY_RENT must return 24 bytes");

    let lamports_per_byte_year = u64::from_le_bytes(ret[0..8].try_into().unwrap());
    let exemption_threshold = f64::from_bits(u64::from_le_bytes(ret[8..16].try_into().unwrap()));
    let min_balance = u64::from_le_bytes(ret[16..24].try_into().unwrap());
    (
        lamports_per_byte_year,
        exemption_threshold,
        min_balance,
        meta.compute_units_consumed,
    )
}

#[test]
#[allow(deprecated)]
fn probe_default_rent_and_simd0437_progressive_schedule() {
    let (mut svm, program_id, payer) = setup_svm_with_probe_program();

    // 1. Measure default LiteSVM 0.9.1 Rent sysvar values.
    let default_rent = svm.get_sysvar::<Rent>();
    assert_eq!(default_rent.lamports_per_byte_year, 3_480);
    assert_eq!(default_rent.exemption_threshold, 2.0);
    assert_eq!(default_rent.burn_percent, 50);
    assert_eq!(ACCOUNT_STORAGE_OVERHEAD, 128);

    // 2. Empirically confirm Token-2022 ImmutableOwner vault size == 170B via GetAccountDataSize.
    let bare_t22_mint = Keypair::new();
    let mint_rent = default_rent.minimum_balance(BASE_MINT_LEN);
    send_tx(
        &mut svm,
        &payer,
        &[&bare_t22_mint],
        &[
            create_account_ix(
                &payer.pubkey(),
                &bare_t22_mint.pubkey(),
                mint_rent,
                BASE_MINT_LEN as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_mint2(
                &TOKEN_2022_ID,
                &bare_t22_mint.pubkey(),
                6,
                &payer.pubkey(),
                None,
            ),
        ],
    );

    let size_meta = send_tx(
        &mut svm,
        &payer,
        &[],
        &[ix_get_account_data_size(
            &TOKEN_2022_ID,
            &bare_t22_mint.pubkey(),
            &[EXT_IMMUTABLE_OWNER],
        )],
    );
    let measured_vault_len =
        u64::from_le_bytes(size_meta.return_data.data[..8].try_into().unwrap()) as usize;
    assert_eq!(measured_vault_len, ACCOUNT_IMMUTABLE_OWNER_LEN);
    assert_eq!(measured_vault_len, 170);

    // Initialize an actual 170-byte ImmutableOwner vault at default rent to prove acceptance.
    let vault = Keypair::new();
    let vault_rent_default = default_rent.minimum_balance(measured_vault_len);
    send_tx(
        &mut svm,
        &payer,
        &[&vault],
        &[
            create_account_ix(
                &payer.pubkey(),
                &vault.pubkey(),
                vault_rent_default,
                measured_vault_len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &vault.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &vault.pubkey(),
                &bare_t22_mint.pubkey(),
                &payer.pubkey(),
            ),
        ],
    );

    // 3. Verify SPEC.md Section 1.3 byte budget:
    //    Lean Pool (5 accounts):
    //      PoolState (512 + 128 = 640) + 2x T22 ImmutableOwner vaults (2 * (170 + 128) = 596)
    //      + lp_mint (82 + 128 = 210) + creator_lp_ata (165 + 128 = 293) = 1,739 B
    //    Extended Pool w/ 16-slot TWAP: 1,739 + 640 = 2,379 B
    let lean_sizes = [
        POOL_STATE_LEAN_LEN,
        measured_vault_len,
        measured_vault_len,
        BASE_MINT_LEN,
        BASE_ACCOUNT_LEN,
    ];
    let twap_sizes = [
        POOL_STATE_TWAP_LEN,
        measured_vault_len,
        measured_vault_len,
        BASE_MINT_LEN,
        BASE_ACCOUNT_LEN,
    ];
    let lean_billed_bytes: u64 = lean_sizes
        .iter()
        .map(|&s| s as u64 + ACCOUNT_STORAGE_OVERHEAD)
        .sum();
    let twap_billed_bytes: u64 = twap_sizes
        .iter()
        .map(|&s| s as u64 + ACCOUNT_STORAGE_OVERHEAD)
        .sum();
    assert_eq!(lean_billed_bytes, 1_739);
    assert_eq!(twap_billed_bytes, 2_379);

    // 4. Test all SIMD-0437 stages via `svm.set_sysvar::<Rent>` AND verify on-chain Pinocchio `Rent::get()`.
    struct SimdStage {
        name: &'static str,
        lamports_per_byte_year: u64,
        exemption_threshold: f64,
        effective_lpb: u64,
        expected_lean_total: u64,
        expected_twap_total: u64,
    }

    let stages = [
        SimdStage {
            name: "Pre-SIMD Default",
            lamports_per_byte_year: 3_480,
            exemption_threshold: 2.0,
            effective_lpb: 6_960,
            expected_lean_total: 12_103_440,
            expected_twap_total: 16_557_840,
        },
        SimdStage {
            name: "SIMD-0437 Step 1",
            lamports_per_byte_year: 6_333,
            exemption_threshold: 1.0,
            effective_lpb: 6_333,
            expected_lean_total: 11_013_087,
            expected_twap_total: 15_066_207,
        },
        SimdStage {
            name: "SIMD-0437 Step 2 (Nov 2026)",
            lamports_per_byte_year: 2_540,
            exemption_threshold: 2.0,
            effective_lpb: 5_080,
            expected_lean_total: 8_834_120,
            expected_twap_total: 12_085_320,
        },
        SimdStage {
            name: "SIMD-0437 Step 3",
            lamports_per_byte_year: 2_575,
            exemption_threshold: 1.0,
            effective_lpb: 2_575,
            expected_lean_total: 4_477_925,
            expected_twap_total: 6_125_925,
        },
        SimdStage {
            name: "SIMD-0437 Step 4",
            lamports_per_byte_year: 661,
            exemption_threshold: 2.0,
            effective_lpb: 1_322,
            expected_lean_total: 2_298_958,
            expected_twap_total: 3_145_038,
        },
        SimdStage {
            name: "SIMD-0437 Step 5 (-90% Final)",
            lamports_per_byte_year: 348,
            exemption_threshold: 2.0,
            effective_lpb: 696,
            expected_lean_total: 1_210_344,
            expected_twap_total: 1_655_784,
        },
    ];

    for stage in stages {
        let mut rent = default_rent.clone();
        rent.lamports_per_byte_year = stage.lamports_per_byte_year;
        rent.exemption_threshold = stage.exemption_threshold;
        svm.set_sysvar::<Rent>(&rent);

        let host_rent = svm.get_sysvar::<Rent>();
        assert_eq!(
            host_rent.lamports_per_byte_year,
            stage.lamports_per_byte_year
        );

        let (sbf_lpby, sbf_thresh, sbf_pool_512, cu_512) =
            query_sbf_rent(&mut svm, program_id, &payer, POOL_STATE_LEAN_LEN);
        let (_, _, sbf_pool_1152, _) =
            query_sbf_rent(&mut svm, program_id, &payer, POOL_STATE_TWAP_LEN);
        let (_, _, sbf_vault_170, _) =
            query_sbf_rent(&mut svm, program_id, &payer, measured_vault_len);

        assert_eq!(sbf_lpby, stage.lamports_per_byte_year);
        assert_eq!(sbf_thresh, stage.exemption_threshold);

        let host_512 = host_rent.minimum_balance(POOL_STATE_LEAN_LEN);
        let host_1152 = host_rent.minimum_balance(POOL_STATE_TWAP_LEN);
        let host_170 = host_rent.minimum_balance(measured_vault_len);
        assert_eq!(sbf_pool_512, host_512);
        assert_eq!(sbf_pool_1152, host_1152);
        assert_eq!(sbf_vault_170, host_170);
        assert_eq!(sbf_pool_512, (512 + 128) * stage.effective_lpb);
        assert_eq!(sbf_pool_1152, (1_152 + 128) * stage.effective_lpb);
        assert_eq!(sbf_vault_170, (170 + 128) * stage.effective_lpb);

        let lean_total: u64 = lean_sizes
            .iter()
            .map(|&s| host_rent.minimum_balance(s))
            .sum();
        let twap_total: u64 = twap_sizes
            .iter()
            .map(|&s| host_rent.minimum_balance(s))
            .sum();
        assert_eq!(lean_total, stage.expected_lean_total);
        assert_eq!(twap_total, stage.expected_twap_total);

        eprintln!(
            "[RENT] {:<30} | eff={} L/B | 512B={} | 1152B={} | 170B={} | Lean={} | TWAP={} | SBF Rent::get CU={}",
            stage.name,
            stage.effective_lpb,
            sbf_pool_512,
            sbf_pool_1152,
            sbf_vault_170,
            lean_total,
            twap_total,
            cu_512
        );
    }

    // 5. Prove creating a brand-new 170B Token-2022 ImmutableOwner vault at Step 5 (696 L/B)
    //    succeeds with only 207,408 lamports (vs 2,074,080 pre-SIMD).
    let step5_rent = svm.get_sysvar::<Rent>();
    let step5_vault_lamports = step5_rent.minimum_balance(measured_vault_len);
    assert_eq!(step5_vault_lamports, 207_408);

    let step5_vault = Keypair::new();
    send_tx(
        &mut svm,
        &payer,
        &[&step5_vault],
        &[
            create_account_ix(
                &payer.pubkey(),
                &step5_vault.pubkey(),
                step5_vault_lamports,
                measured_vault_len as u64,
                &TOKEN_2022_ID,
            ),
            ix_initialize_immutable_owner(&TOKEN_2022_ID, &step5_vault.pubkey()),
            ix_initialize_account3(
                &TOKEN_2022_ID,
                &step5_vault.pubkey(),
                &bare_t22_mint.pubkey(),
                &payer.pubkey(),
            ),
        ],
    );
    assert_eq!(
        svm.get_account(&step5_vault.pubkey()).unwrap().lamports,
        207_408
    );
}
