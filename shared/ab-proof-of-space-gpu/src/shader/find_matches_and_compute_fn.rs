#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod cpu_tests;
#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;

use crate::shader::compute_fn::{compute_fn_impl, metadata_size_bits};
use crate::shader::constants::{
    K, MAX_BUCKET_SIZE, NUM_BUCKETS, NUM_MATCH_BUCKETS, PARAM_BC, REDUCED_MATCHES_COUNT,
};
use crate::shader::find_matches_in_buckets::{
    FindMatchesShared, find_matches_in_buckets_impl, find_right_position,
};
#[cfg(target_arch = "spirv")]
use crate::shader::polyfills::ArrayIndexingPolyfill;
use crate::shader::types::{CompactMetadata, Match, Metadata, Position, PositionExt, PositionR, Y};
use core::mem::MaybeUninit;
use spirv_std_nightly::arch::atomic_i_increment;
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::memory::{Scope, Semantics};
use spirv_std_nightly::spirv;

// TODO: Same number as hardcoded in `#[spirv(compute(threads(..)))]` below, can be removed once
//  https://github.com/Rust-GPU/rust-gpu/discussions/287 is resolved
pub const WORKGROUP_SIZE: u32 = 256;

const {
    assert!(crate::shader::find_matches_in_buckets::WORKGROUP_SIZE == WORKGROUP_SIZE);

    // Metadata of these tables is stored as `CompactMetadata`
    assert!(metadata_size_bits(K, 5) <= u64::BITS);
    assert!(metadata_size_bits(K, 6) <= u64::BITS);
}

/// # Safety
/// `bucket_index` must be within range `0..REDUCED_MATCHES_COUNT`. `matches_count` elements in
/// `matches` must be initialized, `matches` must have valid pointers into left/right buckets and
/// `parent_metadatas`.
#[inline(always)]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
unsafe fn compute_fn_into_buckets_inner<
    const TABLE_NUMBER: u8,
    const PARENT_TABLE_NUMBER: u8,
    ParentMetadata,
    OutputMetadata,
>(
    index: u32,
    left_bucket_base: u32,
    metadatas_offset: u32,
    left_bucket: &[PositionR; MAX_BUCKET_SIZE],
    right_bucket: &[PositionR; MAX_BUCKET_SIZE],
    // TODO: `&[Match]` would have been nicer, but it currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    matches: &[MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    // TODO: This should have been `&[[Metadata; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS]`, but
    //  it currently doesn't compile if flattened:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    parent_metadatas: &[ParentMetadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    bucket_sizes: &mut [u32; NUM_BUCKETS],
    buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE]; NUM_BUCKETS],
    positions: &mut [MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT],
    metadatas: &mut [MaybeUninit<OutputMetadata>; REDUCED_MATCHES_COUNT],
) where
    ParentMetadata: Copy,
    Metadata: From<ParentMetadata>,
    OutputMetadata: From<Metadata>,
{
    // SAFETY: Guaranteed by function contract
    let (bucket_offset, r_target, positions_offset) =
        unsafe { matches[index as usize].assume_init() }.split();

    // SAFETY: Guaranteed by function contract
    let left_position_r = *unsafe { left_bucket.get_unchecked(bucket_offset as usize) };
    let left_position = left_position_r.position;
    let left_r = left_position_r.r.get();

    let right_position = find_right_position(right_bucket, r_target, positions_offset);

    // TODO: Correct version currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    // let left_metadata = parent_metadatas[usize::from(left_position)];
    // let right_metadata = parent_metadatas[usize::from(right_position)];
    // SAFETY: Guaranteed by function contract
    let left_metadata = *unsafe { parent_metadatas.get_unchecked(left_position as usize) };
    // SAFETY: Guaranteed by function contract
    let right_metadata = *unsafe { parent_metadatas.get_unchecked(right_position as usize) };

    let (y, metadata) = compute_fn_impl::<TABLE_NUMBER, PARENT_TABLE_NUMBER>(
        Y::from(left_bucket_base + left_r),
        Metadata::from(left_metadata),
        Metadata::from(right_metadata),
    );

    let (bucket_index, r) = y.into_bucket_index_and_r();
    let bucket_size = &mut bucket_sizes[bucket_index as usize];
    // SAFETY: TODO: Probably should not be unsafe to begin with:
    //  https://github.com/Rust-GPU/rust-gpu/pull/394#issuecomment-3316594485
    let bucket_offset = unsafe {
        atomic_i_increment::<_, { Scope::QueueFamily }, const { Semantics::NONE }>(bucket_size)
    };

    // SAFETY: Bucket size upper bound is known statically to be [`MAX_BUCKET_SIZE`], so
    // `bucket_offset` is always within bounds
    unsafe { buckets[bucket_index as usize].get_unchecked_mut(bucket_offset as usize) }.write(
        PositionR {
            position: Position::from_u32(metadatas_offset + index),
            r,
        },
    );

    positions[index as usize].write([left_position, right_position]);

    // The last table doesn't have any metadata
    if TABLE_NUMBER < 7 {
        metadatas[index as usize].write(OutputMetadata::from(metadata));
    }
}

/// # Safety
/// `bucket_index` must be within range `0..REDUCED_MATCHES_COUNT`. `matches_count` elements in
/// `matches` must be initialized, `matches` must have valid pointers into left/right buckets and
/// `parent_metadatas`.
#[inline(always)]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
unsafe fn compute_fn_into_buckets<
    const TABLE_NUMBER: u8,
    const PARENT_TABLE_NUMBER: u8,
    ParentMetadata,
    OutputMetadata,
>(
    local_invocation_id: u32,
    left_bucket_index: u32,
    left_bucket: &[PositionR; MAX_BUCKET_SIZE],
    right_bucket: &[PositionR; MAX_BUCKET_SIZE],
    matches_count: usize,
    // TODO: `&[Match]` would have been nicer, but it currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    matches: &[MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    // TODO: This should have been `&[[Metadata; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS]`, but
    //  it currently doesn't compile if flattened:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    parent_metadatas: &[ParentMetadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    bucket_sizes: &mut [u32; NUM_BUCKETS],
    buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE]; NUM_BUCKETS],
    positions: &mut [MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT],
    metadatas: &mut [MaybeUninit<OutputMetadata>; REDUCED_MATCHES_COUNT],
) where
    ParentMetadata: Copy,
    Metadata: From<ParentMetadata>,
    OutputMetadata: From<Metadata>,
{
    let left_bucket_base = left_bucket_index * u32::from(PARAM_BC);
    let metadatas_offset = left_bucket_index * REDUCED_MATCHES_COUNT as u32;

    const {
        assert!(REDUCED_MATCHES_COUNT <= WORKGROUP_SIZE as usize * 2);
    }
    // TODO: This should have been a loop, but register usage is too high, see:
    //  https://github.com/Rust-GPU/rust-gpu/issues/462
    // SAFETY: Guaranteed by function contract
    unsafe {
        if (local_invocation_id as usize) < matches_count {
            compute_fn_into_buckets_inner::<TABLE_NUMBER, PARENT_TABLE_NUMBER, _, _>(
                local_invocation_id,
                left_bucket_base,
                metadatas_offset,
                left_bucket,
                right_bucket,
                matches,
                parent_metadatas,
                bucket_sizes,
                buckets,
                positions,
                metadatas,
            );
        }
        if ((local_invocation_id + WORKGROUP_SIZE) as usize) < matches_count {
            compute_fn_into_buckets_inner::<TABLE_NUMBER, PARENT_TABLE_NUMBER, _, _>(
                local_invocation_id + WORKGROUP_SIZE,
                left_bucket_base,
                metadatas_offset,
                left_bucket,
                right_bucket,
                matches,
                parent_metadatas,
                bucket_sizes,
                buckets,
                positions,
                metadatas,
            );
        }
    }
}

/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads. All buckets must contain valid positions.
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
pub unsafe fn find_matches_and_compute_fn<
    const TABLE_NUMBER: u8,
    const PARENT_TABLE_NUMBER: u8,
    ParentMetadata,
    OutputMetadata,
>(
    local_invocation_id: UVec3,
    workgroup_id: UVec3,
    parent_buckets: &[[PositionR; MAX_BUCKET_SIZE]; NUM_BUCKETS],
    parent_metadatas: &[ParentMetadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    bucket_sizes: &mut [u32; NUM_BUCKETS],
    buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE]; NUM_BUCKETS],
    positions: &mut [[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    metadatas: &mut [[MaybeUninit<OutputMetadata>; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    shared: &mut FindMatchesShared,
) where
    ParentMetadata: Copy,
    Metadata: From<ParentMetadata>,
    OutputMetadata: From<Metadata>,
{
    let local_invocation_id = local_invocation_id.x;
    let workgroup_id = workgroup_id.x;

    let left_bucket_index = workgroup_id as usize;
    let left_bucket = &parent_buckets[left_bucket_index];
    let right_bucket = &parent_buckets[left_bucket_index + 1];
    let positions = &mut positions[left_bucket_index];
    let metadatas = &mut metadatas[left_bucket_index];
    let left_bucket_index = left_bucket_index as u32;

    // TODO: Truncate buckets to reduced size here once it compiles:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    // SAFETY: Guaranteed by function contract
    let matches_count = unsafe {
        find_matches_in_buckets_impl(
            local_invocation_id,
            left_bucket_index,
            left_bucket,
            right_bucket,
            matches,
            shared,
        )
    };

    // SAFETY: Guaranteed by function contract and call to `find_matches_in_buckets_impl`
    unsafe {
        compute_fn_into_buckets::<TABLE_NUMBER, PARENT_TABLE_NUMBER, _, _>(
            local_invocation_id,
            left_bucket_index,
            left_bucket,
            right_bucket,
            matches_count as usize,
            matches,
            parent_metadatas,
            bucket_sizes,
            buckets,
            positions,
            metadatas,
        );
    }
}

/// Metadata of the parent table is not stored separately and is derived from `parent_positions`.
///
/// Buckets need to be sorted by position afterward due to concurrent writes that do not have
/// deterministic order. Content of the bucket beyond the size specified in `bucket_sizes` is
/// undefined.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads.
#[spirv(compute(threads(256), entry_point_name = "find_matches_and_compute_f3"))]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
pub unsafe fn find_matches_and_compute_f3(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] parent_buckets: &[[PositionR; MAX_BUCKET_SIZE];
         NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)]
    parent_positions: &[[Position; 2]; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] bucket_sizes: &mut [u32; NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 3)] buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE];
             NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 4)] positions: &mut [[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 5)] metadatas: &mut [[MaybeUninit<Metadata>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(workgroup)] matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    #[spirv(workgroup)] shared: &mut FindMatchesShared,
) {
    // SAFETY: Guaranteed by function contract
    unsafe {
        find_matches_and_compute_fn::<3, 2, _, _>(
            local_invocation_id,
            workgroup_id,
            parent_buckets,
            parent_positions,
            bucket_sizes,
            buckets,
            positions,
            metadatas,
            matches,
            shared,
        );
    }
}

/// Buckets need to be sorted by position afterward due to concurrent writes that do not have
/// deterministic order. Content of the bucket beyond the size specified in `bucket_sizes` is
/// undefined.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads.
#[spirv(compute(threads(256), entry_point_name = "find_matches_and_compute_f4"))]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
pub unsafe fn find_matches_and_compute_f4(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] parent_buckets: &[[PositionR; MAX_BUCKET_SIZE];
         NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)]
    parent_metadatas: &[Metadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] bucket_sizes: &mut [u32; NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 3)] buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE];
             NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 4)] positions: &mut [[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 5)] metadatas: &mut [[MaybeUninit<Metadata>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(workgroup)] matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    #[spirv(workgroup)] shared: &mut FindMatchesShared,
) {
    // SAFETY: Guaranteed by function contract
    unsafe {
        find_matches_and_compute_fn::<4, 3, _, _>(
            local_invocation_id,
            workgroup_id,
            parent_buckets,
            parent_metadatas,
            bucket_sizes,
            buckets,
            positions,
            metadatas,
            matches,
            shared,
        );
    }
}

/// Buckets need to be sorted by position afterward due to concurrent writes that do not have
/// deterministic order. Content of the bucket beyond the size specified in `bucket_sizes` is
/// undefined.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads.
#[spirv(compute(threads(256), entry_point_name = "find_matches_and_compute_f5"))]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
pub unsafe fn find_matches_and_compute_f5(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] parent_buckets: &[[PositionR; MAX_BUCKET_SIZE];
         NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)]
    parent_metadatas: &[Metadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] bucket_sizes: &mut [u32; NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 3)] buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE];
             NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 4)] positions: &mut [[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 5)] metadatas: &mut [[MaybeUninit<CompactMetadata>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(workgroup)] matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    #[spirv(workgroup)] shared: &mut FindMatchesShared,
) {
    // SAFETY: Guaranteed by function contract
    unsafe {
        find_matches_and_compute_fn::<5, 4, _, _>(
            local_invocation_id,
            workgroup_id,
            parent_buckets,
            parent_metadatas,
            bucket_sizes,
            buckets,
            positions,
            metadatas,
            matches,
            shared,
        );
    }
}

/// Buckets need to be sorted by position afterward due to concurrent writes that do not have
/// deterministic order. Content of the bucket beyond the size specified in `bucket_sizes` is
/// undefined.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads.
#[spirv(compute(threads(256), entry_point_name = "find_matches_and_compute_f6"))]
#[expect(
    clippy::too_many_arguments,
    reason = "Both I/O and Vulkan stuff together take a lot of arguments"
)]
pub unsafe fn find_matches_and_compute_f6(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] parent_buckets: &[[PositionR; MAX_BUCKET_SIZE];
         NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)]
    parent_metadatas: &[CompactMetadata; REDUCED_MATCHES_COUNT * NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] bucket_sizes: &mut [u32; NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 3)] buckets: &mut [[MaybeUninit<PositionR>; MAX_BUCKET_SIZE];
             NUM_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 4)] positions: &mut [[MaybeUninit<[Position; 2]>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 5)] metadatas: &mut [[MaybeUninit<CompactMetadata>; REDUCED_MATCHES_COUNT];
             NUM_MATCH_BUCKETS],
    #[spirv(workgroup)] matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    #[spirv(workgroup)] shared: &mut FindMatchesShared,
) {
    // SAFETY: Guaranteed by function contract
    unsafe {
        find_matches_and_compute_fn::<6, 5, _, _>(
            local_invocation_id,
            workgroup_id,
            parent_buckets,
            parent_metadatas,
            bucket_sizes,
            buckets,
            positions,
            metadatas,
            matches,
            shared,
        );
    }
}
