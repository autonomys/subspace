use substrate_build_script_utils::{generate_cargo_keys, rerun_if_git_head_changed};

fn main() {
    check_curve25519_dalek_backend();

    generate_cargo_keys();

    rerun_if_git_head_changed();
}

// TODO: Remove once curve25519-dalek 4.x is no longer in the dependency graph.
// RUSTSEC-2026-0620: curve25519-dalek 4.1.3's AVX-512 backend computes incorrect results and is
// selected by default on x86_64. Its build script picks the backend from the
// `curve25519_dalek_backend` cfg, which Cargo exposes to build scripts as `CARGO_CFG_*`.
// `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` and `target.*.rustflags` entries in any cargo config all
// replace `build.rustflags`, so a build path that sets any of them has to repeat the cfg; fail
// here instead of silently shipping the broken backend.
fn check_curve25519_dalek_backend() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
        && std::env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").as_deref() != Ok("serial")
    {
        panic!(
            "curve25519-dalek must use the serial backend on x86_64: RUSTSEC-2026-0620. Append \
             `--cfg curve25519_dalek_backend=\"serial\"` to the rustflags in effect (`RUSTFLAGS`, \
             `CARGO_ENCODED_RUSTFLAGS`, or a `target.*.rustflags` entry in any cargo config)"
        );
    }
}
