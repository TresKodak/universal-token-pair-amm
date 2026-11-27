//! Shared LiteSVM test harness utilities for loading compiled SBF `.so` artifacts.

use litesvm::LiteSVM;
use solana_address::Address;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

static SBF_BUILD_ONCE: OnceLock<PathBuf> = OnceLock::new();

/// Resolves the workspace root directory from `tests/litesvm`.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("tests/litesvm must reside two directories below workspace root")
        .to_path_buf()
}

/// Resolves `universal_amm.so`, building it via `cargo-build-sbf` if not already compiled.
pub fn ensure_universal_amm_sbf_binary() -> PathBuf {
    SBF_BUILD_ONCE
        .get_or_init(|| {
            let root = workspace_root();
            let deploy_dir = env::var("SBF_OUT_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| root.join("target").join("deploy"));
            let so_path = deploy_dir.join("universal_amm.so");

            if so_path.exists() {
                return so_path;
            }

            let manifest_path = root
                .join("programs")
                .join("universal-amm")
                .join("Cargo.toml");

            let mut cmd = Command::new(if cfg!(windows) {
                "cargo-build-sbf.exe"
            } else {
                "cargo-build-sbf"
            });
            cmd.current_dir(&root)
                .arg("--manifest-path")
                .arg(&manifest_path)
                .arg("--sbf-out-dir")
                .arg(&deploy_dir);

            if env::var_os("HOME").is_none() {
                if let Some(user_profile) = env::var_os("USERPROFILE") {
                    cmd.env("HOME", user_profile);
                }
            }

            let status = cmd
                .status()
                .expect("failed to spawn cargo-build-sbf to compile universal_amm.so");
            assert!(
                status.success(),
                "cargo-build-sbf failed with status: {status}"
            );
            assert!(
                so_path.exists(),
                "expected compiled SBF binary at {}",
                so_path.display()
            );

            so_path
        })
        .clone()
}

/// Instantiates a fresh `LiteSVM` environment with `universal_amm.so` deployed at `universal_amm::ID`.
pub fn setup_svm_with_universal_amm() -> (LiteSVM, Address) {
    let so_path = ensure_universal_amm_sbf_binary();
    let program_bytes = fs::read(&so_path).unwrap_or_else(|err| {
        panic!(
            "failed reading compiled SBF program {}: {err}",
            so_path.display()
        )
    });

    let program_id = Address::new_from_array(universal_amm::ID);
    let mut svm = LiteSVM::new();
    svm.add_program(program_id, &program_bytes)
        .expect("loading universal_amm.so into LiteSVM must succeed");

    (svm, program_id)
}
