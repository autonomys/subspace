#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;

use crate::shader::constants::{
    BUCKET_SIZE_UPPER_BOUND_SECURITY_BITS, K, MAX_BUCKET_SIZE, NUM_BUCKETS, REDUCED_BUCKET_SIZE,
    bucket_size_upper_bound,
};
#[cfg(target_arch = "spirv")]
use crate::shader::polyfills::ArrayIndexingPolyfill;
use crate::shader::types::PositionR;
use spirv_std_nightly::arch::workgroup_memory_barrier_with_group_sync;
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::spirv;

// TODO: Same number as hardcoded in `#[spirv(compute(threads(..)))]` below, can be removed once
//  https://github.com/Rust-GPU/rust-gpu/discussions/287 is resolved
pub const WORKGROUP_SIZE: u32 = 256;

/// Number of elements that are sorted, must be a power of two.
///
/// This is less than [`MAX_BUCKET_SIZE`], but the probability of a bucket having more elements is
/// negligible too. They would be ignored.
const SORTED_BUCKET_SIZE: usize = WORKGROUP_SIZE as usize * 2;

const {
    assert!(SORTED_BUCKET_SIZE.is_power_of_two());
    assert!(SORTED_BUCKET_SIZE <= MAX_BUCKET_SIZE);
    assert!(
        SORTED_BUCKET_SIZE >= bucket_size_upper_bound(K, BUCKET_SIZE_UPPER_BOUND_SECURITY_BITS)
    );
}

/// # Safety
/// `local_invocation_id` must be within `0..WORKGROUP_SIZE` range, `bit_position` must be within
/// `0..SORTED_BUCKET_SIZE.ilog2()` range.
#[inline(always)]
unsafe fn perform_compare_swap<T, LessOrEqual>(
    local_invocation_id: u32,
    bit_position: u32,
    block_size: usize,
    shared_bucket: &mut [T; SORTED_BUCKET_SIZE],
    // TODO: Should have been just `fn()`, but https://github.com/Rust-GPU/rust-gpu/issues/452
    less_or_equal: LessOrEqual,
) where
    T: Copy,
    LessOrEqual: Fn(&T, &T) -> bool,
{
    // Take a pair `(a_offset, b_offset)` where indices differ only at `bit_position` and swaps them
    let pair_id = local_invocation_id as usize;
    // Bits above `bit_position`
    let high = (pair_id >> bit_position) << (bit_position + 1);
    // Bits below `bit_position`
    let low = pair_id & (u32::MAX as usize).unbounded_shr(u32::BITS - bit_position);
    let a_offset = high | low;
    let b_offset = a_offset | (1 << bit_position);

    // Determine the sort direction: ascending if `a_offset`'s bit at `block_size` is `0`.
    // This alternates direction in bitonic merges to create sorted sequences.
    let ascending = (a_offset & block_size) == 0;

    // Both offsets are `pair_id` with an extra bit inserted at `bit_position`. The number of
    // possible values of `pair_id` is half of `SORTED_BUCKET_SIZE`, hence offsets are always within
    // `0..SORTED_BUCKET_SIZE` range.

    // SAFETY: Offset is within `0..SORTED_BUCKET_SIZE` range, see above
    let a = *unsafe { shared_bucket.get_unchecked(a_offset) };
    // SAFETY: Offset is within `0..SORTED_BUCKET_SIZE` range, see above
    let b = *unsafe { shared_bucket.get_unchecked(b_offset) };

    // Only update when necessary
    if less_or_equal(&a, &b) != ascending {
        // SAFETY: Offset is within `0..SORTED_BUCKET_SIZE` range, see above
        *unsafe { shared_bucket.get_unchecked_mut(a_offset) } = b;
        // SAFETY: Offset is within `0..SORTED_BUCKET_SIZE` range, see above
        *unsafe { shared_bucket.get_unchecked_mut(b_offset) } = a;
    }
}

/// # Safety
/// `local_invocation_id` must be within `0..WORKGROUP_SIZE` range.
#[inline(always)]
unsafe fn sort_shared_bucket<T, LessOrEqual>(
    local_invocation_id: u32,
    shared_bucket: &mut [T; SORTED_BUCKET_SIZE],
    // TODO: Should have been just `fn()`, but https://github.com/Rust-GPU/rust-gpu/issues/452
    less_or_equal: LessOrEqual,
) where
    T: Copy,
    LessOrEqual: Fn(&T, &T) -> bool,
{
    // Iterate over merger stages, doubling block_size each time
    for merger_stage in 1..=SORTED_BUCKET_SIZE.ilog2() {
        let block_size = 1 << merger_stage;
        // For each stage, process bit positions in reverse for bitonic comparisons
        for bit_position in (0..merger_stage).rev() {
            // SAFETY: `local_invocation_id` is guaranteed by function contract, `bit_position` is
            // below `merger_stage`, which is at most `SORTED_BUCKET_SIZE.ilog2()`
            unsafe {
                perform_compare_swap(
                    local_invocation_id,
                    bit_position,
                    block_size,
                    shared_bucket,
                    &less_or_equal,
                );
            }

            workgroup_memory_barrier_with_group_sync();
        }
    }
}

#[inline(always)]
fn load_into_shared_bucket(
    local_invocation_id: u32,
    bucket_size: u32,
    bucket: &[PositionR; MAX_BUCKET_SIZE],
    shared_bucket: &mut [PositionR; SORTED_BUCKET_SIZE],
) {
    for bucket_offset in
        (local_invocation_id as usize..SORTED_BUCKET_SIZE).step_by(WORKGROUP_SIZE as usize)
    {
        let position_r = if bucket_offset < bucket_size as usize {
            // SAFETY: `bucket_offset` is within `0..SORTED_BUCKET_SIZE` range, which is not larger
            // than `0..MAX_BUCKET_SIZE`
            *unsafe { bucket.get_unchecked(bucket_offset) }
        } else {
            PositionR::SENTINEL
        };
        // SAFETY: `bucket_offset` is within `0..SORTED_BUCKET_SIZE` range
        *unsafe { shared_bucket.get_unchecked_mut(bucket_offset) } = position_r;
    }
}

#[inline(always)]
fn store_from_shared_bucket(
    local_invocation_id: u32,
    bucket: &mut [PositionR; MAX_BUCKET_SIZE],
    shared_bucket: &[PositionR; SORTED_BUCKET_SIZE],
) {
    const {
        assert!(REDUCED_BUCKET_SIZE <= SORTED_BUCKET_SIZE);
    }

    // The rest of the elements are never used
    for bucket_offset in
        (local_invocation_id as usize..REDUCED_BUCKET_SIZE).step_by(WORKGROUP_SIZE as usize)
    {
        // SAFETY: `bucket_offset` is within `0..REDUCED_BUCKET_SIZE` range, which is not larger
        // than `0..SORTED_BUCKET_SIZE`
        *unsafe { bucket.get_unchecked_mut(bucket_offset) } =
            *unsafe { shared_bucket.get_unchecked(bucket_offset) };
    }
}

/// Sort a bucket using bitonic sort
///
/// # Safety
/// `local_invocation_id` must be within `0..WORKGROUP_SIZE` range.
unsafe fn sort_bucket_impl(
    local_invocation_id: u32,
    bucket_size: u32,
    bucket: &[PositionR; MAX_BUCKET_SIZE],
    sorted_bucket: &mut [PositionR; MAX_BUCKET_SIZE],
    shared_bucket: &mut [PositionR; SORTED_BUCKET_SIZE],
) {
    load_into_shared_bucket(local_invocation_id, bucket_size, bucket, shared_bucket);

    workgroup_memory_barrier_with_group_sync();

    // SAFETY: Guaranteed by function contract
    unsafe {
        sort_shared_bucket(
            local_invocation_id,
            shared_bucket,
            #[inline(always)]
            |a, b| a.position <= b.position,
        );
    }

    store_from_shared_bucket(local_invocation_id, sorted_bucket, shared_bucket);
}

/// Sorted buckets are written separately from the original ones, so that the next table can be
/// written into the same `buckets`. Its elements are written in random order, which is faster if
/// the destination was used recently and is still in the cache of the GPU.
///
/// NOTE: bucket sizes are zeroed after use, only the first `REDUCED_BUCKET_SIZE` elements of sorted
/// buckets are written
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads.
#[spirv(compute(threads(256), entry_point_name = "sort_buckets"))]
pub unsafe fn sort_buckets(
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] bucket_sizes: &mut [u32; NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)] buckets: &[[PositionR; MAX_BUCKET_SIZE];
         NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] sorted_buckets: &mut [[PositionR; MAX_BUCKET_SIZE];
             NUM_BUCKETS],
    #[spirv(workgroup)] shared_bucket: &mut [PositionR; SORTED_BUCKET_SIZE],
) {
    let local_invocation_id = local_invocation_id.x;
    let workgroup_id = workgroup_id.x;

    // Process one bucket per workgroup
    // TODO: More idiomatic version currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    let bucket_size = bucket_sizes[workgroup_id as usize];
    let bucket = &buckets[workgroup_id as usize];
    let sorted_bucket = &mut sorted_buckets[workgroup_id as usize];

    // SAFETY: Guaranteed by function contract
    unsafe {
        sort_bucket_impl(
            local_invocation_id,
            bucket_size,
            bucket,
            sorted_bucket,
            shared_bucket,
        );
    }

    if local_invocation_id == 0 {
        bucket_sizes[workgroup_id as usize] = 0;
    }
}
