#[cfg(all(test, not(target_arch = "spirv")))]
pub(super) mod cpu_tests;
#[cfg(all(test, not(miri), not(target_arch = "spirv")))]
mod gpu_tests;
pub mod rmap;

use crate::shader::constants::{
    MAX_BUCKET_SIZE, PARAM_B, PARAM_C, PARAM_M, REDUCED_BUCKET_SIZE, REDUCED_MATCHES_COUNT,
};
use crate::shader::find_matches_in_buckets::rmap::Rmap;
use crate::shader::sort_buckets::sort_shared_bucket;
use crate::shader::types::{Match, Position, PositionExt, PositionR, R};
use core::mem::MaybeUninit;
use spirv_std_nightly::arch::{atomic_i_add, workgroup_memory_barrier_with_group_sync};
use spirv_std_nightly::glam::UVec3;
use spirv_std_nightly::memory::{Scope, Semantics};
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
/// entry, and each invocation is responsible for exactly one of those `m`, so the part of the
/// target that doesn't depend on `r` is computed once here rather than for every `r`.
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
    matches_counter: u32,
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
/// The first [`REDUCED_MATCHES_COUNT`] matches in sorted order are the same as the CPU
/// implementation would produce. Matches are collected in an arbitrary order and only those that
/// fit into `matches` are kept, then sorted. In the rare case when there are more matches than fit,
/// the [`REDUCED_MATCHES_COUNT`]th smallest key among the kept matches is an upper bound for that
/// of all matches, so matching is repeated with matches above that key skipped, until everything
/// fits. Keys are unique, so the bound decreases with every repetition and the loop always ends.
///
/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads with `local_invocation_id` corresponding to the
/// thread index. All buckets must contain valid positions.
// TODO: Try to reduce the `matches` size further by processing `left_bucket` in chunks (like halves
//  for example)
#[inline(always)]
pub(super) unsafe fn find_matches_in_buckets_impl(
    local_invocation_id: u32,
    left_bucket_index: u32,
    // TODO: These should use `REDUCED_BUCKET_SIZE`, but it currently doesn't compile:
    //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
    left_bucket: &[PositionR; MAX_BUCKET_SIZE],
    right_bucket: &[PositionR; MAX_BUCKET_SIZE],
    matches: &mut [MaybeUninit<Match>; MAX_BUCKET_SIZE],
    shared: &mut FindMatchesShared,
) -> u32 {
    const CHUNK_SIZE: usize = WORKGROUP_SIZE as usize / PARAM_M as usize;

    const {
        // `CHUNK_SIZE` with `PARAM_M` must cover workgroup exactly
        assert!(CHUNK_SIZE as u32 * PARAM_M as u32 == WORKGROUP_SIZE);
        // The bucket size should be possible to iterate in exact chunks
        assert!(REDUCED_BUCKET_SIZE.is_multiple_of(CHUNK_SIZE));
    }

    let FindMatchesShared {
        rmap,
        matches_counter,
    } = shared;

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
    // Matches with a larger key are skipped, nothing is skipped until there is an overflow
    let mut max_key = Match::SENTINEL.cmp_key();
    // The counter is not reset when matching is repeated, instead its value before that is
    // subtracted, which avoids synchronizing invocations around the reset
    let mut matches_counter_base = 0_u32;

    let matches_count = loop {
        // TODO: More idiomatic version currently doesn't compile:
        //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
        for chunk_index in 0..REDUCED_BUCKET_SIZE / CHUNK_SIZE {
            let bucket_offset = chunk_index * CHUNK_SIZE + index_within_chunk;
            let PositionR { position, r } = left_bucket[bucket_offset];
            let left_r = r.get();

            // TODO: Wouldn't it make more sense to check the size here instead of sentinel?
            // Check if reached the end of the bucket
            let (m, local_matches_count) = if position == Position::SENTINEL {
                (Match::SENTINEL, 0)
            } else {
                let r_target = left_target.calculate(left_r);

                // SAFETY: Right targets are guaranteed to be within `0..PARAM_BC` range
                let local_matches_count = rmap.num_r_items(unsafe { R::new(r_target) });

                let m = if local_matches_count == 0 {
                    Match::SENTINEL
                } else {
                    // SAFETY: `bucket_offset` is guaranteed to be within `0..MAX_BUCKET_SIZE`
                    // range, `m` is guaranteed to be within `0..PARAM_M` range, `r_target` is
                    // guaranteed to be within `0..PARAM_BC` range
                    unsafe { Match::new(bucket_offset as u32, m, r_target) }
                };

                (m, local_matches_count)
            };

            // The second match has the next key, so it can only be skipped together with the
            // first one or on its own
            let local_matches_count = if local_matches_count == 0 || m.cmp_key() > max_key {
                0
            } else if local_matches_count == 2 && m.with_second_position().cmp_key() > max_key {
                1
            } else {
                local_matches_count
            };

            if local_matches_count >= 1 {
                // SAFETY: TODO: Probably should not be unsafe to begin with:
                //  https://github.com/Rust-GPU/rust-gpu/pull/394#issuecomment-3316594485
                let local_matches_offset = (unsafe {
                    atomic_i_add::<_, { Scope::Workgroup }, const { Semantics::NONE }>(
                        matches_counter,
                        local_matches_count,
                    )
                } - matches_counter_base) as usize;

                // Matches that don't fit are dropped, which is handled after sorting
                if local_matches_offset < MAX_BUCKET_SIZE {
                    matches[local_matches_offset].write(m);
                }
                if local_matches_count == 2 && local_matches_offset + 1 < MAX_BUCKET_SIZE {
                    matches[local_matches_offset + 1].write(m.with_second_position());
                }
            }
        }

        workgroup_memory_barrier_with_group_sync();

        let matches_count = *matches_counter - matches_counter_base;

        for index in ((matches_count + local_invocation_id) as usize..MAX_BUCKET_SIZE)
            .step_by(WORKGROUP_SIZE as usize)
        {
            matches[index].write(Match::SENTINEL);
        }

        workgroup_memory_barrier_with_group_sync();

        // SAFETY: `local_invocation_id` is guaranteed by function contract
        unsafe {
            sort_shared_bucket(local_invocation_id, matches, |a, b| {
                // SAFETY: Initialized above
                a.assume_init().cmp_key() <= b.assume_init().cmp_key()
            });
        }

        if matches_count as usize <= MAX_BUCKET_SIZE {
            break matches_count;
        }

        // SAFETY: All matches are initialized when there was an overflow
        max_key = unsafe { matches[REDUCED_MATCHES_COUNT - 1].assume_init() }.cmp_key();
        matches_counter_base += matches_count;

        // Make sure all invocations have read the key before matches are written again
        workgroup_memory_barrier_with_group_sync();
    };

    matches_count.min(REDUCED_MATCHES_COUNT as u32)
}

/// # Safety
/// Must be called from [`WORKGROUP_SIZE`] threads. All buckets must contain valid positions.
#[spirv(compute(threads(256), entry_point_name = "find_matches_in_buckets"))]
pub unsafe fn find_matches_in_buckets(
    #[spirv(local_invocation_id)] local_invocation_id: UVec3,
    #[spirv(workgroup_id)] workgroup_id: UVec3,
    #[spirv(storage_buffer, descriptor_set = 0, binding = 0)] buckets: &[[PositionR;
          MAX_BUCKET_SIZE]],
    #[spirv(storage_buffer, descriptor_set = 0, binding = 1)] matches: &mut [[MaybeUninit<Match>;
              MAX_BUCKET_SIZE]],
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
