#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;

use crate::shader::constants::{NUM_CHUNKS, NUM_S_BUCKETS};
use crate::shader::find_matches_and_compute_f7::{NUM_ELEMENTS_PER_S_BUCKET, ProofTargets};
use crate::shader::find_proofs::Proofs;
use crate::shader::types::{Position, PositionExt};
use core::mem::MaybeUninit;
use spirv_std_nightly::arch::{atomic_i_add, workgroup_memory_barrier_with_group_sync};
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::memory::{Scope, Semantics};
use spirv_std_nightly::spirv;

// TODO: Same number as hardcoded in `#[spirv(compute(threads(..)))]` below, can be removed once
//  https://github.com/Rust-GPU/rust-gpu/discussions/287 is resolved
pub const WORKGROUP_SIZE: u32 = 256;
/// Number of words with a bit for each s-bucket processed by a workgroup
const FOUND_PROOFS_WORDS_PER_WORKGROUP: u32 = WORKGROUP_SIZE / u32::BITS;

const {
    assert!((NUM_S_BUCKETS as u32).is_multiple_of(WORKGROUP_SIZE));
    // Each invocation counts proofs of a single preceding workgroup
    assert!(NUM_S_BUCKETS as u32 / WORKGROUP_SIZE <= WORKGROUP_SIZE);
}

/// Store proof targets of the first [`NUM_CHUNKS`] s-buckets with proofs.
///
/// There are usually more s-buckets with proofs than that, the rest of them are not used. The index
/// in `proof_targets` is the number of preceding s-buckets with proofs, so there are no gaps.
/// `proofs` must already contain which s-buckets have proofs, see
/// [`mark_found_proofs`](crate::shader::mark_found_proofs).
///
/// If there are fewer s-buckets with proofs, then the rest of `proof_targets` is not written.
///
/// `num_preceding_proofs` must be zero-initialized.
///
/// NOTE: bucket sizes are zeroed after use
#[spirv(compute(threads(256), entry_point_name = "select_proof_targets"))]
pub fn select_proof_targets(
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] bucket_sizes: &mut [u32;
             NUM_S_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)] buckets: &[[ProofTargets; NUM_ELEMENTS_PER_S_BUCKET];
         NUM_S_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] proofs: &Proofs,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 3)] proof_targets: &mut [MaybeUninit<[Position; 2]>;
             NUM_CHUNKS],
    #[spirv(workgroup)] num_preceding_proofs: &mut u32,
) {
    let local_invocation_id = local_invocation_id.x;
    let workgroup_id = workgroup_id.x;

    let count_proofs = |word_index: u32| {
        // SAFETY: Initialized by `mark_found_proofs` shader
        unsafe { proofs.found_proofs[word_index as usize].assume_init() }.count_ones()
    };

    // Count proofs in all preceding workgroups together
    if local_invocation_id < workgroup_id {
        let mut num_proofs = 0;
        for word_offset in 0..FOUND_PROOFS_WORDS_PER_WORKGROUP {
            num_proofs +=
                count_proofs(local_invocation_id * FOUND_PROOFS_WORDS_PER_WORKGROUP + word_offset);
        }

        // TODO: Remove this after https://github.com/gfx-rs/wgpu/pull/11563 is released. It doesn't
        //  change the value, but naga rejects atomics that use a value from a loop directly.
        let num_proofs = num_proofs.min(FOUND_PROOFS_WORDS_PER_WORKGROUP * u32::BITS);

        // SAFETY: TODO: Probably should not be unsafe to begin with:
        //  https://github.com/Rust-GPU/rust-gpu/pull/394#issuecomment-3316594485
        unsafe {
            atomic_i_add::<_, { Scope::Workgroup }, const { Semantics::NONE }>(
                num_preceding_proofs,
                num_proofs,
            );
        }
    }

    workgroup_memory_barrier_with_group_sync();

    let s_bucket = (workgroup_id * WORKGROUP_SIZE + local_invocation_id) as usize;
    let bucket_size = bucket_sizes[s_bucket];
    bucket_sizes[s_bucket] = 0;

    if bucket_size == 0 {
        return;
    }

    // Index of the proof is the number of proofs before it
    let proof_index = {
        let first_word_index = workgroup_id * FOUND_PROOFS_WORDS_PER_WORKGROUP;
        let word_offset = local_invocation_id / u32::BITS;

        let mut proof_index = *num_preceding_proofs;
        for previous_word_offset in 0..word_offset {
            proof_index += count_proofs(first_word_index + previous_word_offset);
        }

        // SAFETY: Initialized by `mark_found_proofs` shader
        let last_word =
            unsafe { proofs.found_proofs[(first_word_index + word_offset) as usize].assume_init() };
        // Only keep bits of s-buckets before this one
        let last_word_mask = (1 << (local_invocation_id % u32::BITS)) - 1;

        (proof_index + (last_word & last_word_mask).count_ones()) as usize
    };

    if proof_index >= NUM_CHUNKS {
        return;
    }

    // The order of elements in the bucket is not deterministic, use the one with the smallest
    // position in the last table
    let mut min_proof_targets = ProofTargets {
        absolute_position: u32::MAX,
        positions: [Position::SENTINEL; 2],
    };
    for index in 0..bucket_size {
        let proof_targets = buckets[s_bucket][index as usize];
        if proof_targets.absolute_position < min_proof_targets.absolute_position {
            min_proof_targets = proof_targets;
        }
    }

    proof_targets[proof_index].write(min_proof_targets.positions);
}
