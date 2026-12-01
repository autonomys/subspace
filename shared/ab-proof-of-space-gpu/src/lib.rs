//! Proof of space plotting utilities for GPU (Vulkan/Metal).
//!
//! Similarly to `ab-proof-of-space`, max supported `K` within range `15..=24` due to internal data
//! structures used (`ab-proof-of-space` also supports `K=25`, but this crate doesn't for now).

#![cfg_attr(target_arch = "spirv", no_std)]
#![cfg_attr(not(target_arch = "spirv"), feature(macroless_generic_const_args))]
#![feature(
    const_block_items,
    funnel_shifts,
    generic_const_args,
    generic_const_items,
    min_generic_const_args,
    mut_restriction,
    step_trait
)]
#![expect(incomplete_features, reason = "generic_const_*")]
#![cfg_attr(
    all(test, not(target_arch = "spirv")),
    feature(const_convert, const_trait_impl)
)]
#![cfg_attr(
    all(test, not(any(miri, target_arch = "spirv"))),
    feature(maybe_uninit_fill)
)]
// TODO: Remove if/when this is addressed:
//  https://github.com/rust-lang/rust-clippy/issues/17524#issuecomment-5405010966
#![cfg_attr(test, expect(clippy::manual_assert_eq, reason = "False-positive"))]
// TODO: Remove once https://github.com/gfx-rs/wgpu/pull/9953 is released
#![recursion_limit = "256"]

#[cfg(not(target_arch = "spirv"))]
mod host;
// This is used for benchmarks of isolated shaders externally, not for general use
#[doc(hidden)]
pub mod shader;

// TODO: Remove gate after https://github.com/Rust-GPU/rust-gpu/pull/249
#[cfg(not(target_arch = "spirv"))]
pub use crate::shader::find_proofs::ProofsHost;
#[cfg(not(target_arch = "spirv"))]
pub use host::{Device, GpuRecordsEncoderInstance, ProofsHostWrapper, RecordEncodingError};
#[cfg(not(target_arch = "spirv"))]
use subspace_core_primitives::pos::PosProof;
#[cfg(not(target_arch = "spirv"))]
pub use wgpu::{Backend, DeviceType};

// TODO: Remove gate after https://github.com/Rust-GPU/rust-gpu/pull/249
#[cfg(not(target_arch = "spirv"))]
const {
    assert!(PosProof::K >= 15 && PosProof::K <= 24);
}
