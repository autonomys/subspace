#[cfg(all(test, not(target_arch = "spirv")))]
pub(super) mod cpu_tests;
#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;
mod match_set;
pub mod rmap;

use crate::shader::constants::{
    MAX_BUCKET_SIZE, PARAM_B, PARAM_C, PARAM_M, REDUCED_BUCKET_SIZE, REDUCED_MATCHES_COUNT,
};
use crate::shader::find_matches_in_buckets::match_set::MatchSet;
use crate::shader::find_matches_in_buckets::rmap::Rmap;
use crate::shader::types::{Match, Position, PositionExt, PositionR, R};
use core::mem::MaybeUninit;
use spirv_std_nightly::arch::workgroup_memory_barrier_with_group_sync;
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::spirv;

// TODO: Same number as hardcoded in `#[spirv(compute(threads(..)))]` below, can be removed once
//  https://github.com/Rust-GPU/rust-gpu/discussions/287 is resolved
pub const WORKGROUP_SIZE: u32 = 256;

/// `a + b` modulo `modulus`.
///
/// Both `a` and `b` must be below `modulus`, which puts the sum below `modulus * 2` and turns the
/// modulo into a single conditional subtraction.
#[inline(always)]
fn add_mod(a: u32, b: u32, modulus: u32) -> u32 {
    let sum = a + b;

    if sum >= modulus { sum - modulus } else { sum }
}

/// Left target of a single `m` of the left bucket with a given parity.
///
/// Two `y`s match when `r` of the right entry is one of the [`PARAM_M`] targets of `r` of the left
/// entry. The part of the target that doesn't depend on `r` is computed here, so an invocation that
/// processes many `r` with the same `m` only does it once.
#[derive(Debug, Copy, Clone)]
struct LeftTarget {
    m: u32,
    /// `(2 * m + parity)^2 % PARAM_C`
    square: u32,
}

impl LeftTarget {
    fn new(parity: u32, m: u32) -> Self {
        let value = 2 * m + parity;

        Self {
            m,
            square: (value * value) % u32::from(PARAM_C),
        }
    }

    /// Calculate the target of `r`.
    ///
    /// `r / PARAM_C` is below `PARAM_B` and `m` is below `PARAM_M`, `r % PARAM_C` and the square
    /// are both below `PARAM_C`, so both modulo operations are conditional subtractions rather
    /// than real divisions, and the one division left is shared by both halves.
    fn calculate(self, r: u32) -> u32 {
        let param_b = u32::from(PARAM_B);
        let param_c = u32::from(PARAM_C);

        add_mod(r / param_c, self.m, param_b) * param_c + add_mod(r % param_c, self.square, param_c)
    }
}

#[derive(Debug, Copy, Clone)]
pub struct FindMatchesShared {
    rmap: Rmap,
    match_set: MatchSet,
}

/// Find position of the right entry of a match.
///
/// `positions_offset` is `0` for the first entry with `r_target` in the right bucket and `1` for
/// the second one, such entry must exist.
///
/// All entries of a chunk are compared before deciding whether to stop, so they can be loaded
/// together. Deciding after each entry would mean waiting for every entry to be loaded separately.
/// All invocations read the same entries, which some GPUs only do once per subgroup.
#[inline(always)]
pub(super) fn find_right_position(
    // TODO: These should use `REDUCED_BUCKET_SIZE`, but it currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    right_bucket: &[PositionR; MAX_BUCKET_SIZE],
    r_target: u32,
    positions_offset: u32,
) -> Position {
    const CHUNK_SIZE: usize = 8;

    const {
        assert!(REDUCED_BUCKET_SIZE.is_multiple_of(CHUNK_SIZE));
    }

    let mut entries_to_skip = positions_offset;
    let mut right_offset = 0;
    for chunk_index in 0..REDUCED_BUCKET_SIZE / CHUNK_SIZE {
        let chunk_offset = chunk_index * CHUNK_SIZE;

        // Each bit corresponds to an entry of the chunk and is set if the entry has `r_target`. For
        // example, `0b0010_0100` means that entries `2` and `5` do.
        let mut matching_entries = 0_u32;
        for offset in 0..CHUNK_SIZE {
            let r = right_bucket[chunk_offset + offset].r;
            matching_entries |= u32::from(r.get() == r_target) << offset;
        }

        let num_matching_entries = matching_entries.count_ones();
        // Check if the entry is in this chunk
        if num_matching_entries > entries_to_skip {
            if entries_to_skip == 1 {
                // Clear the lowest set bit to skip the first entry, `0b0010_0100` becomes
                // `0b0010_0000`
                matching_entries &= matching_entries - 1;
            }
            // The lowest set bit corresponds to the entry, which is `2` for `0b0010_0100` and `5`
            // for `0b0010_0000`
            right_offset = chunk_offset + matching_entries.trailing_zeros() as usize;
            break;
        }
        // The first entry might be in this chunk and the second one in one of the following chunks
        entries_to_skip -= num_matching_entries;
    }

    right_bucket[right_offset].position
}

// TODO: Reuse code from `ab-proof-of-space` after https://github.com/Rust-GPU/rust-gpu/pull/249 and
//  https://github.com/Rust-GPU/rust-gpu/discussions/301
/// Returns the number of matches found.
///
/// Matches are the same and in the same order as the CPU implementation would produce: ordered by
/// the offset of the left entry, then by `m`, with the rest of matches past
/// [`REDUCED_MATCHES_COUNT`] dropped. They are found in an arbitrary order and only marked in
/// [`MatchSet`] at first. Once all of them are known, the index of each match is the number of
/// matches before it.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads with `local_invocation_id` corresponding to the
/// thread index. All buckets must contain valid positions, followed by sentinel values until the
/// end of the bucket. `shared` must be zero-initialized.
#[inline(always)]
pub(super) unsafe fn find_matches_in_buckets_impl(
    local_invocation_id: u32,
    left_bucket_index: u32,
    // TODO: These should use `REDUCED_BUCKET_SIZE`, but it currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    left_bucket: &[PositionR; MAX_BUCKET_SIZE],
    right_bucket: &[PositionR; MAX_BUCKET_SIZE],
    matches: &mut [MaybeUninit<Match>; REDUCED_MATCHES_COUNT],
    shared: &mut FindMatchesShared,
) -> u32 {
    const CHUNK_SIZE: usize = WORKGROUP_SIZE as usize / PARAM_M as usize;

    const {
        // `CHUNK_SIZE` with `PARAM_M` must cover workgroup exactly
        assert!(CHUNK_SIZE as u32 * PARAM_M as u32 == WORKGROUP_SIZE);
        // The bucket size should be possible to iterate in exact chunks
        assert!(REDUCED_BUCKET_SIZE.is_multiple_of(CHUNK_SIZE));
    }

    let FindMatchesShared { rmap, match_set } = shared;

    for index in
        (local_invocation_id as usize..REDUCED_BUCKET_SIZE).step_by(WORKGROUP_SIZE as usize)
    {
        let PositionR { position, r } = right_bucket[index];

        // TODO: Wouldn't it make more sense to check the size here instead of sentinel?
        if position == Position::SENTINEL {
            break;
        }

        rmap.add_with_data_parallel(r);
    }

    workgroup_memory_barrier_with_group_sync();

    let parity = left_bucket_index % 2;
    // `m` and hence its square are the same for every iteration of the loop below, which is why
    // the square is computed here rather than for each `r` separately
    let m = local_invocation_id % u32::from(PARAM_M);
    let left_target = LeftTarget::new(parity, m);
    // First `PARAM_M` invocations in a workgroup process the first chunk index, next `PARAM_M`
    // process the second chunk index and so on, with each chunk index corresponding to `PARAM_M`
    // `r_target` values
    let index_within_chunk = local_invocation_id as usize / PARAM_M as usize;

    // TODO: More idiomatic version currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    for chunk_index in 0..REDUCED_BUCKET_SIZE / CHUNK_SIZE {
        let bucket_offset = chunk_index * CHUNK_SIZE + index_within_chunk;
        let PositionR { position, r } = left_bucket[bucket_offset];

        // TODO: Wouldn't it make more sense to check the size here instead of sentinel?
        // Sentinel values are padded to the end of the bucket
        if position == Position::SENTINEL {
            break;
        }

        let r_target = left_target.calculate(r.get());
        // SAFETY: Right targets are guaranteed to be within `0..PARAM_BC` range
        let num_matches = rmap.num_r_items(unsafe { R::new(r_target) });

        if num_matches > 0 {
            match_set.insert_data_parallel(bucket_offset, m, num_matches);
        }
    }

    workgroup_memory_barrier_with_group_sync();

    for bucket_offset in
        (local_invocation_id as usize..REDUCED_BUCKET_SIZE).step_by(WORKGROUP_SIZE as usize)
    {
        let (mut low_ms, mut high_ms) = match_set.ms(bucket_offset);
        if low_ms == 0 && high_ms == 0 {
            continue;
        }

        let left_r = left_bucket[bucket_offset].r.get();
        let mut match_index = match_set.num_matches_before(bucket_offset) as usize;

        // Both words are processed in the same loop, such that invocations with bits in different
        // words do not have to wait for each other
        while low_ms != 0 || high_ms != 0 {
            let m = if low_ms != 0 {
                let m = low_ms.trailing_zeros();
                // Clear the lowest set bit
                low_ms &= low_ms - 1;
                m
            } else {
                let m = u32::BITS + high_ms.trailing_zeros();
                // Clear the lowest set bit
                high_ms &= high_ms - 1;
                m
            };

            let r_target = LeftTarget::new(parity, m).calculate(left_r);
            // SAFETY: `bucket_offset` is guaranteed to be within `0..MAX_BUCKET_SIZE` range,
            // `r_target` is guaranteed to be within `0..PARAM_BC` range
            let first_match = unsafe { Match::new(bucket_offset as u32, r_target) };

            if match_index < REDUCED_MATCHES_COUNT {
                matches[match_index].write(first_match);
            }
            match_index += 1;

            // SAFETY: Right targets are guaranteed to be within `0..PARAM_BC` range
            if rmap.num_r_items(unsafe { R::new(r_target) }) == 2 {
                if match_index < REDUCED_MATCHES_COUNT {
                    matches[match_index].write(first_match.with_second_position());
                }
                match_index += 1;
            }
        }
    }

    workgroup_memory_barrier_with_group_sync();

    match_set.num_matches().min(REDUCED_MATCHES_COUNT as u32)
}

/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads. All buckets must contain valid positions.
#[spirv(compute(threads(256), entry_point_name = "find_matches_in_buckets"))]
pub unsafe fn find_matches_in_buckets(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] buckets: &[[PositionR;
          MAX_BUCKET_SIZE]],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)]
    matches: &mut [[MaybeUninit<Match>; REDUCED_MATCHES_COUNT]],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 2)] matches_counts: &mut [MaybeUninit<
        u32,
    >],
    #[spirv(workgroup)] shared: &mut FindMatchesShared,
) {
    let local_invocation_id = local_invocation_id.x;
    let workgroup_id = workgroup_id.x;

    let left_bucket_index = workgroup_id as usize;
    if left_bucket_index >= buckets.len() - 1 {
        return;
    }

    let left_bucket = &buckets[left_bucket_index];
    let right_bucket = &buckets[left_bucket_index + 1];
    let matches = &mut matches[left_bucket_index];
    let matches_count = &mut matches_counts[left_bucket_index];

    // TODO: Truncate buckets to reduced size here once it compiles:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    // SAFETY: Guaranteed by function contract
    matches_count.write(unsafe {
        find_matches_in_buckets_impl(
            local_invocation_id,
            left_bucket_index as u32,
            left_bucket,
            right_bucket,
            matches,
            shared,
        )
    });
}
