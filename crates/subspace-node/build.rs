use substrate_build_script_utils::{generate_cargo_keys, rerun_if_git_head_changed};

fn main() {
    check_curve25519_dalek_backend();

    generate_cargo_keys();

    rerun_if_git_head_changed();
}

// RUSTSEC-2026-0620: curve25519-dalek 4.1.3's AVX-512 backend computes incorrect results and is
// selected by default on x86_64. Its build script picks the backend from the
// `curve25519_dalek_backend` cfg, which Cargo exposes to build scripts as `CARGO_CFG_*`.
// `RUSTFLAGS` replaces `.cargo/config.toml`, so any build path that sets it has to repeat the cfg;
// fail here instead of silently shipping the broken backend.
fn check_curve25519_dalek_backend() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
        && std::env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").as_deref() != Ok("serial")
    {
        panic!(
            "curve25519-dalek must use the serial backend on x86_64: RUSTSEC-2026-0620. Put \
             `--cfg curve25519_dalek_backend=\"serial\"` in the effective rustflags (`RUSTFLAGS` \
             overrides `.cargo/config.toml`)"
        );
    }
}
