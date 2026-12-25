#[cfg(all(test, not(target_arch = "spirv")))]
mod tests;

use crate::shader::constants::{PARAM_M, REDUCED_BUCKET_SIZE};
use spirv_std_nightly::arch::{atomic_i_add, atomic_or};
use spirv_std_nightly::memory::{Scope, Semantics};

/// Number of words that store one bit for each `m`
const WORDS_PER_ENTRY: usize = PARAM_M as usize / u32::BITS as usize;
/// Counts of individual entries are packed into bytes
const COUNTS_PER_WORD: usize = size_of::<u32>();
const ENTRIES_PER_BLOCK: usize = 16;
const NUM_BLOCKS: usize = REDUCED_BUCKET_SIZE / ENTRIES_PER_BLOCK;

const {
    assert!(WORDS_PER_ENTRY == 2);
    assert!(REDUCED_BUCKET_SIZE.is_multiple_of(ENTRIES_PER_BLOCK));
    assert!(ENTRIES_PER_BLOCK.is_multiple_of(COUNTS_PER_WORD));
    // Each `m` has two matches at most, their total number must fit into a byte
    assert!(PARAM_M as u32 * 2 <= u8::MAX as u32);
}

/// A set of `(bucket_offset, m)` pairs that have matches.
///
/// `bucket_offset` is an offset of an entry in the left bucket. Pairs can be inserted concurrently
/// in any order, after which it is possible to tell how many matches there are before any entry
/// without sorting them.
#[derive(Debug, Copy, Clone)]
pub(super) struct MatchSet {
    /// One bit for each `m` of each entry
    ms: [u32; REDUCED_BUCKET_SIZE * WORDS_PER_ENTRY],
    /// Number of matches of each entry, see [`COUNTS_PER_WORD`]
    entry_counts: [u32; REDUCED_BUCKET_SIZE / COUNTS_PER_WORD],
    /// Number of matches of each block of [`ENTRIES_PER_BLOCK`] entries
    block_counts: [u32; NUM_BLOCKS],
}

impl MatchSet {
    #[cfg(test)]
    #[inline(always)]
    fn new() -> Self {
        Self {
            ms: [0; _],
            entry_counts: [0; _],
            block_counts: [0; _],
        }
    }

    /// Insert a pair with `num_matches` matches, which must be `1` or `2`.
    ///
    /// Each pair must be inserted at most once.
    #[inline(always)]
    pub(super) fn insert_data_parallel(&mut self, bucket_offset: usize, m: u32, num_matches: u32) {
        let ms = &mut self.ms[bucket_offset * WORDS_PER_ENTRY + (m / u32::BITS) as usize];
        let m_bit = 1 << (m % u32::BITS);
        let entry_counts = &mut self.entry_counts[bucket_offset / COUNTS_PER_WORD];
        let entry_count = num_matches << ((bucket_offset % COUNTS_PER_WORD) as u32 * u8::BITS);
        let block_count = &mut self.block_counts[bucket_offset / ENTRIES_PER_BLOCK];

        if cfg!(target_arch = "spirv") {
            // SAFETY: TODO: Probably should not be unsafe to begin with:
            //  https://github.com/Rust-GPU/rust-gpu/pull/394#issuecomment-3316594485
            unsafe {
                atomic_or::<_, { Scope::Workgroup }, const { Semantics::NONE }>(ms, m_bit);
                atomic_i_add::<_, { Scope::Workgroup }, const { Semantics::NONE }>(
                    entry_counts,
                    entry_count,
                );
                atomic_i_add::<_, { Scope::Workgroup }, const { Semantics::NONE }>(
                    block_count,
                    num_matches,
                );
            }
        } else {
            *ms |= m_bit;
            *entry_counts += entry_count;
            *block_count += num_matches;
        }
    }

    /// Returns bits of `m`s inserted for an entry, starting with the least significant bit of the
    /// first word
    #[inline(always)]
    pub(super) fn ms(&self, bucket_offset: usize) -> (u32, u32) {
        let word_offset = bucket_offset * WORDS_PER_ENTRY;

        (self.ms[word_offset], self.ms[word_offset + 1])
    }

    /// Total number of matches
    #[inline(always)]
    pub(super) fn num_matches(&self) -> u32 {
        let mut num_matches = 0;
        // TODO: More idiomatic version currently doesn't compile:
        //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
        #[cfg_attr(
            not(target_arch = "spirv"),
            expect(
                clippy::needless_range_loop,
                reason = "Intentional workaround for rust-gpu"
            )
        )]
        for block_index in 0..NUM_BLOCKS {
            num_matches += self.block_counts[block_index];
        }

        num_matches
    }

    /// Number of matches of all entries before `bucket_offset`
    #[inline(always)]
    pub(super) fn num_matches_before(&self, bucket_offset: usize) -> u32 {
        let block_index = bucket_offset / ENTRIES_PER_BLOCK;
        let word_index = bucket_offset / COUNTS_PER_WORD;

        let mut num_matches = 0;
        // TODO: More idiomatic version currently doesn't compile:
        //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
        #[cfg_attr(
            not(target_arch = "spirv"),
            expect(
                clippy::needless_range_loop,
                reason = "Intentional workaround for rust-gpu"
            )
        )]
        for previous_block_index in 0..NUM_BLOCKS {
            // Multiplication instead of `if` avoids a branch for each block
            num_matches += self.block_counts[previous_block_index]
                * u32::from(previous_block_index < block_index);
        }

        // Only keep counts of entries before `bucket_offset` in the last word
        let last_word_mask = (1 << ((bucket_offset % COUNTS_PER_WORD) as u32 * u8::BITS)) - 1;
        let mut byte_sums = Self::sum_bytes(self.entry_counts[word_index] & last_word_mask);
        // TODO: More idiomatic version currently doesn't compile:
        //  https://github.com/Rust-GPU/rust-gpu/issues/241#issuecomment-3005693043
        #[cfg_attr(
            not(target_arch = "spirv"),
            expect(
                clippy::needless_range_loop,
                reason = "Intentional workaround for rust-gpu"
            )
        )]
        for previous_word_index in block_index * (ENTRIES_PER_BLOCK / COUNTS_PER_WORD)..word_index {
            byte_sums += Self::sum_bytes(self.entry_counts[previous_word_index]);
        }

        num_matches + byte_sums
    }

    #[inline(always)]
    fn sum_bytes(word: u32) -> u32 {
        // Pairs of bytes first, then both halves
        let pair_sums = (word & 0x00ff_00ff) + ((word >> u8::BITS) & 0x00ff_00ff);

        (pair_sums & u32::from(u16::MAX)) + (pair_sums >> u16::BITS)
    }
}
