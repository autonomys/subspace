#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;

use crate::shader::constants::NUM_S_BUCKETS;
use crate::shader::find_proofs::Proofs;
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::spirv;

// TODO: Same number as hardcoded in `#[spirv(compute(threads(..)))]` below, can be removed once
//  https://github.com/Rust-GPU/rust-gpu/discussions/287 is resolved
pub const WORKGROUP_SIZE: u32 = 256;
/// Each invocation writes a whole word with a bit for each s-bucket
pub const S_BUCKETS_PER_INVOCATION: u32 = u32::BITS;

const {
    assert!((NUM_S_BUCKETS as u32).is_multiple_of(WORKGROUP_SIZE * S_BUCKETS_PER_INVOCATION));
}

/// Store which s-buckets have at least one proof
#[spirv(compute(threads(256), entry_point_name = "mark_found_proofs"))]
pub fn mark_found_proofs(
    #[spirv(global_invocation_id)] global_invocation_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] bucket_sizes: &[u32; NUM_S_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)] proofs: &mut Proofs,
) {
    let word_index = global_invocation_id.x;

    let mut found_proofs = 0;
    for bit in 0..S_BUCKETS_PER_INVOCATION {
        let s_bucket = word_index * S_BUCKETS_PER_INVOCATION + bit;
        found_proofs |= u32::from(bucket_sizes[s_bucket as usize] > 0) << bit;
    }

    proofs.found_proofs[word_index as usize].write(found_proofs);
}
