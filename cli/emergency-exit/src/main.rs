//! Sovereign non-custodial direct-RPC withdrawal CLI (M1 scaffold).
//!
//! Per Blueprint Section 6.3, legitimate LPs always retain direct-RPC exit capability
//! independent of any hosted web frontend or API gateway.

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Sovereign direct-RPC LP exit and excess-rent recovery CLI for Universal Pair.
#[derive(Debug, Parser)]
#[command(
    name = "emergency-exit",
    version,
    about = "Non-custodial direct-RPC LP withdrawal and SIMD-0437 rent recovery CLI"
)]
pub struct Cli {
    /// Solana JSON-RPC endpoint URL (direct validator or private RPC).
    #[arg(
        long,
        default_value = "https://api.mainnet-beta.solana.com",
        global = true
    )]
    pub rpc_url: String,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Commands {
    /// Validate pool address and build a direct-RPC LP withdrawal plan.
    WithdrawLp {
        /// Pool state address (strict ASCII Base58).
        #[arg(long)]
        pool: String,

        /// LP token amount in raw base units to burn and redeem.
        #[arg(long)]
        lp_amount: u64,

        /// Minimum acceptable token_0 output in raw base units.
        #[arg(long, default_value_t = 0)]
        min_amount_0: u64,

        /// Minimum acceptable token_1 output in raw base units.
        #[arg(long, default_value_t = 0)]
        min_amount_1: u64,

        /// Print unsigned transaction plan without broadcasting.
        #[arg(long, default_value_t = true)]
        dry_run: bool,
    },
}

/// Validates strict ASCII Base58 encoding to block CVE-2025-27611 Unicode homographs.
pub fn validate_ascii_base58_pubkey(input: &str) -> Result<(), &'static str> {
    if !input.is_ascii() {
        return Err("non-ASCII characters rejected (CVE-2025-27611 homograph defense)");
    }
    let bytes = input.as_bytes();
    if !(32..=44).contains(&bytes.len()) {
        return Err("invalid Base58 public key length (expected 32..=44 ASCII chars)");
    }
    if !bytes.iter().all(|b| BASE58_ALPHABET.contains(b)) {
        return Err("invalid Base58 character outside canonical Bitcoin/Solana alphabet");
    }
    Ok(())
}

pub fn run(cli: Cli) -> Result<String, &'static str> {
    match cli.command {
        Commands::WithdrawLp {
            pool,
            lp_amount,
            min_amount_0,
            min_amount_1,
            dry_run,
        } => {
            validate_ascii_base58_pubkey(&pool)?;
            if lp_amount == 0 {
                return Err("lp_amount must be greater than zero");
            }
            Ok(format!(
                "sovereign-exit plan ready: rpc={} pool={} lp_amount={} min_0={} min_1={} dry_run={}",
                cli.rpc_url, pool, lp_amount, min_amount_0, min_amount_1, dry_run
            ))
        }
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(summary) => println!("{summary}"),
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    #[test]
    fn cli_help_flag_renders_cleanly() {
        let err = Cli::try_parse_from(["emergency-exit", "--help"])
            .expect_err("--help exits via clap DisplayHelp");
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
    }

    #[test]
    fn dry_run_withdraw_lp_plan_succeeds_for_valid_base58() {
        let cli = Cli::try_parse_from([
            "emergency-exit",
            "withdraw-lp",
            "--pool",
            "11111111111111111111111111111111",
            "--lp-amount",
            "500000",
        ])
        .expect("valid arguments should parse");

        let output = run(cli).expect("valid pool and lp_amount should succeed");
        assert!(output.contains("sovereign-exit plan ready"));
        assert!(output.contains("lp_amount=500000"));
    }

    #[test]
    fn blocks_unicode_homograph_addresses() {
        // Cyrillic small letter 'а' (\u{0430}) lookalike in Base58 string
        let spoofed = "So1111111111111111111111111111111111111111\u{0430}";
        let err = validate_ascii_base58_pubkey(spoofed).unwrap_err();
        assert!(err.contains("CVE-2025-27611"));
    }
}
