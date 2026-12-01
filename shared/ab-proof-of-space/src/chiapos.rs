//! Chia proof of space reimplementation in Rust

mod constants;
mod table;
#[cfg(all(feature = "alloc", test))]
mod tests;

#[cfg(feature = "alloc")]
use crate::PosProofs;
use crate::chiapos::constants::NUM_TABLES;
#[cfg(feature = "alloc")]
use crate::chiapos::table::types::Position;
use crate::chiapos::table::types::{Metadata, X, Y};
#[cfg(feature = "alloc")]
use crate::chiapos::table::{PrunedTable, Table};
use crate::chiapos::table::{compute_f1, compute_fn, has_match};
#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use array_reshape::Flatten;
use core::mem::MaybeUninit;
#[cfg(feature = "alloc")]
use core::mem::offset_of;
use core::{array, hint};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
#[cfg(any(feature = "full-chiapos", test))]
use sha2::{Digest, Sha256};
#[cfg(feature = "alloc")]
use subspace_core_primitives::pieces::Record;
#[cfg(feature = "alloc")]
use subspace_core_primitives::pos::PosProof;
#[cfg(feature = "alloc")]
use subspace_core_primitives::sectors::SBucket;

/// Supported K values for Chia proof of space tables
pub impl(self) trait SupportedKValue {}

/// Size of the proof in bytes for a given `K` value
pub const PROOF_SIZE<const K: u8>: usize =
    2usize.pow(u32::from(NUM_TABLES - 1)) * usize::from(K) / u8::BITS as usize;

/// Proof-of-space proofs
#[derive(Debug)]
#[cfg(feature = "alloc")]
#[repr(C)]
pub struct Proofs<const K: u8> {
    /// S-buckets at which proofs were found.
    ///
    /// S-buckets are grouped by 8, within each `u8` bits right to left (LSB) indicate the presence
    /// of a proof for corresponding s-bucket, so that the whole array of bytes can be thought as a
    /// large set of bits.
    ///
    /// There are always exactly [`Record::NUM_CHUNKS`] proofs produced/bits set to `1`, some of
    /// which may be [`Proofs::PLACEHOLDER_PROOF`].
    pub mut(self) found_proofs: [u8; Record::NUM_S_BUCKETS / u8::BITS as usize],
    /// [`Record::NUM_CHUNKS`] proofs, corresponding to set bits of `found_proofs`.
    pub mut(self) proofs: [[u8; PROOF_SIZE::<K>]; const { Record::NUM_CHUNKS }],
}

#[cfg(feature = "alloc")]
impl From<Box<Proofs<const { PosProof::K }>>> for Box<PosProofs> {
    // TODO: `no_panic::no_panic` fails to parse const generic arguments
    // #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn from(proofs: Box<Proofs<const { PosProof::K }>>) -> Self {
        // Statically ensure types are the same
        const {
            assert!(size_of::<Proofs<const { PosProof::K }>>() == size_of::<PosProofs>());
            assert!(align_of::<Proofs<const { PosProof::K }>>() == align_of::<PosProofs>());
            assert!(
                offset_of!(Proofs<const { PosProof::K }>, found_proofs)
                    == offset_of!(PosProofs, found_proofs)
            );
            assert!(
                offset_of!(Proofs<const { PosProof::K }>, proofs) == offset_of!(PosProofs, proofs)
            );
        }
        // SAFETY: Both structs have an identical layout with `#[repr(C)]` internals
        unsafe { Box::from_raw(Box::into_raw(proofs).cast()) }
    }
}

#[cfg(feature = "alloc")]
impl<const K: u8> Proofs<K> {
    /// Proof for s-buckets that are marked as having a proof without actually having one.
    ///
    /// There are always exactly [`Record::NUM_CHUNKS`] proofs, but very rarely fewer s-buckets have
    /// a proof (roughly once in `2^40` seeds for `K = 20`). Then the first s-buckets without a
    /// proof are marked as having this all-zero one instead. It can be used for encoding like any
    /// other proof, but it is not a valid proof.
    pub const PLACEHOLDER_PROOF: [u8; PROOF_SIZE::<K>] = [0; PROOF_SIZE::<K>];

    /// Get proof for specified s-bucket (if exists).
    ///
    /// Note that this is not the most efficient API possible, so prefer using the `proofs` field
    /// directly if the use case allows.
    #[inline]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    pub fn for_s_bucket(&self, s_bucket: SBucket) -> Option<[u8; PROOF_SIZE::<K>]> {
        let proof_index = PosProofs::proof_index_for_s_bucket(&self.found_proofs, s_bucket)?;

        // SAFETY: Protected invariant of the data structure
        unsafe {
            hint::assert_unchecked(proof_index < Record::NUM_CHUNKS);
        }

        Some(self.proofs[proof_index])
    }

    /// Initialize `found_proofs` with zeroes and return both fields separately so that proofs can
    /// be written into still uninitialized `proofs`
    #[inline(always)]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn split_uninit(
        proofs: &mut MaybeUninit<Self>,
    ) -> (
        &mut [u8; Record::NUM_S_BUCKETS / u8::BITS as usize],
        &mut [MaybeUninit<[u8; PROOF_SIZE::<K>]>; const { Record::NUM_CHUNKS }],
    ) {
        let proofs_ptr = proofs.as_mut_ptr();
        // SAFETY: This is the correct way to access uninit reference to the inner field
        let found_proofs = unsafe {
            (&raw mut (*proofs_ptr).found_proofs)
                .as_uninit_mut()
                .expect("Not null; qed")
        };
        let found_proofs = found_proofs.write([0; _]);
        // SAFETY: This is the correct way to access uninit reference to the inner field
        let proofs = unsafe {
            (&raw mut (*proofs_ptr).proofs)
                .cast::<[MaybeUninit<_>; const { Record::NUM_CHUNKS }]>()
                .as_mut_unchecked()
        };

        (found_proofs, proofs)
    }
}

type Seed = [u8; 32];
#[cfg(any(feature = "full-chiapos", test))]
type Challenge = [u8; 32];
#[cfg(any(feature = "full-chiapos", test))]
type Quality = [u8; 32];

/// Pick position in `table_number` based on challenge bits
#[cfg(all(feature = "alloc", any(feature = "full-chiapos", test)))]
const fn pick_position(
    [left_position, right_position]: [Position; 2],
    last_5_challenge_bits: u8,
    table_number: u8,
) -> Position {
    if ((last_5_challenge_bits >> (table_number - 2)) & 1) == 0 {
        left_position
    } else {
        right_position
    }
}

/// Number of positions after expanding each of `N` positions into a pair
#[cfg(feature = "alloc")]
const EXPANDED_POSITIONS<const N: usize>: usize = N * 2;

/// Expand each position into the pair of positions in the parent table it was derived from
#[cfg(feature = "alloc")]
#[inline(always)]
#[cfg_attr(feature = "no-panic", no_panic::no_panic)]
fn expand_positions<const N: usize>(
    positions: [Position; N],
    expand: impl Fn(Position) -> [Position; 2],
) -> [Position; EXPANDED_POSITIONS::<N>] {
    positions.map(expand).flatten()
}

/// Number of s-buckets without a target in the last table that get [`Proofs::PLACEHOLDER_PROOF`],
/// such that there are exactly [`Record::NUM_CHUNKS`] proofs in total
#[cfg(feature = "alloc")]
#[inline(always)]
#[cfg_attr(feature = "no-panic", no_panic::no_panic)]
fn num_placeholder_proofs(
    table_6_proof_targets: &[[Position; 2]; const { Record::NUM_S_BUCKETS }],
) -> usize {
    let num_targets = table_6_proof_targets
        .iter()
        .filter(|&table_6_proof_targets| table_6_proof_targets != &[Position::ZERO; 2])
        .count();

    Record::NUM_CHUNKS.saturating_sub(num_targets)
}

/// Collection of Chia tables
#[derive(Debug)]
pub struct Tables<const K: u8>
where
    Self: SupportedKValue,
{
    #[cfg(feature = "alloc")]
    table_2: PrunedTable<K, 2>,
    #[cfg(feature = "alloc")]
    table_3: PrunedTable<K, 3>,
    #[cfg(feature = "alloc")]
    table_4: PrunedTable<K, 4>,
    #[cfg(feature = "alloc")]
    table_5: PrunedTable<K, 5>,
    #[cfg(feature = "alloc")]
    table_6: PrunedTable<K, 6>,
    #[cfg(feature = "alloc")]
    table_7: Table<K, 7>,
}

impl<const K: u8> Tables<K>
where
    Self: SupportedKValue,
{
    /// Create Chia proof of space tables.
    ///
    /// There is also `Self::create_parallel()` that can achieve higher performance and lower
    /// latency at the cost of lower CPU efficiency and higher memory usage.
    #[cfg(all(feature = "alloc", any(feature = "full-chiapos", test)))]
    pub fn create(seed: Seed) -> Self {
        let table_1 = Table::<K, 1>::create(seed);
        let (table_2, _) = Table::<K, 2>::create(table_1);
        let (table_3, table_2) = Table::<K, 3>::create(table_2);
        let (table_4, table_3) = Table::<K, 4>::create(table_3);
        let (table_5, table_4) = Table::<K, 5>::create(table_4);
        let (table_6, table_5) = Table::<K, 6>::create(table_5);
        let (table_7, table_6) = Table::<K, 7>::create(table_6);

        Self {
            table_2,
            table_3,
            table_4,
            table_5,
            table_6,
            table_7,
        }
    }

    /// Create proofs.
    ///
    /// This is an optimized combination of `Self::create()` and `Self::find_proof()`.
    ///
    /// There is also `Self::create_proofs_parallel()` that can achieve higher performance and lower
    /// latency at the cost of lower CPU efficiency and higher memory usage.
    #[cfg(feature = "alloc")]
    pub fn create_proofs(seed: Seed) -> Box<Proofs<K>> {
        let table_1 = Table::<K, 1>::create(seed);
        let (table_2, _) = Table::<K, 2>::create(table_1);
        let (table_3, table_2) = Table::<K, 3>::create(table_2);
        let (table_4, table_3) = Table::<K, 4>::create(table_3);
        let (table_5, table_4) = Table::<K, 5>::create(table_4);
        let (table_6, table_5) = Table::<K, 6>::create(table_5);
        let (table_6_proof_targets, table_6) = Table::<K, 7>::create_proof_targets(table_6);

        let mut proofs = Box::<Proofs<K>>::new_uninit();
        Self::find_proofs_internal(
            &table_2,
            &table_3,
            &table_4,
            &table_5,
            &table_6,
            &table_6_proof_targets,
            &mut proofs,
        );

        // SAFETY: `Proofs::split_uninit()` initialized `found_proofs`, and
        // `Self::find_proofs_internal()` wrote all `Record::NUM_CHUNKS` proofs
        unsafe { proofs.assume_init() }
    }

    /// Find a proof for each s-bucket that has a target in the last table, using
    /// [`Proofs::PLACEHOLDER_PROOF`] where necessary to always write exactly [`Record::NUM_CHUNKS`]
    /// proofs
    // TODO: Rewrite this more efficiently
    #[cfg(feature = "alloc")]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn find_proofs_internal(
        table_2: &PrunedTable<K, 2>,
        table_3: &PrunedTable<K, 3>,
        table_4: &PrunedTable<K, 4>,
        table_5: &PrunedTable<K, 5>,
        table_6: &PrunedTable<K, 6>,
        table_6_proof_targets: &[[Position; 2]; const { Record::NUM_S_BUCKETS }],
        proofs: &mut MaybeUninit<Proofs<K>>,
    ) {
        let (found_proofs, proofs) = Proofs::<K>::split_uninit(proofs);

        let mut num_placeholder_proofs = num_placeholder_proofs(table_6_proof_targets);
        let mut num_found_proofs = 0_usize;
        'outer: for (table_6_proof_targets, found_proofs) in table_6_proof_targets
            .as_chunks::<{ u8::BITS as usize }>()
            .0
            .iter()
            .zip(found_proofs)
        {
            for (proof_offset, table_6_proof_targets) in table_6_proof_targets.iter().enumerate() {
                let proof = if table_6_proof_targets != &[Position::ZERO; 2] {
                    Self::find_proof_raw_internal(
                        table_2,
                        table_3,
                        table_4,
                        table_5,
                        table_6,
                        *table_6_proof_targets,
                    )
                } else if let Some(remaining) = num_placeholder_proofs.checked_sub(1) {
                    num_placeholder_proofs = remaining;
                    Proofs::<K>::PLACEHOLDER_PROOF
                } else {
                    continue;
                };

                *found_proofs |= 1 << proof_offset;

                // TODO: Remove once https://github.com/rust-lang/rust/issues/162834 is resolved
                // SAFETY: The loop is stopped as soon as `Record::NUM_CHUNKS` proofs are found
                unsafe {
                    hint::assert_unchecked(num_found_proofs < Record::NUM_CHUNKS);
                }
                proofs[num_found_proofs].write(proof);
                num_found_proofs += 1;

                if num_found_proofs == Record::NUM_CHUNKS {
                    break 'outer;
                }
            }
        }

        // Targets and placeholders add up to at least `Record::NUM_CHUNKS`
        debug_assert_eq!(num_found_proofs, Record::NUM_CHUNKS);
    }

    /// Almost the same as [`Self::create()`], but uses parallelism internally for better
    /// performance and lower latency at the cost of lower CPU efficiency and higher memory usage
    #[cfg(all(feature = "parallel", any(feature = "full-chiapos", test)))]
    pub fn create_parallel(seed: Seed) -> Self {
        let table_1 = Table::<K, 1>::create_parallel(seed);
        let (table_2, _) = Table::<K, 2>::create_parallel(table_1);
        let (table_3, table_2) = Table::<K, 3>::create_parallel(table_2);
        let (table_4, table_3) = Table::<K, 4>::create_parallel(table_3);
        let (table_5, table_4) = Table::<K, 5>::create_parallel(table_4);
        let (table_6, table_5) = Table::<K, 6>::create_parallel(table_5);
        let (table_7, table_6) = Table::<K, 7>::create_parallel(table_6);

        Self {
            table_2,
            table_3,
            table_4,
            table_5,
            table_6,
            table_7,
        }
    }

    /// Almost the same as [`Self::create_proofs()`], but uses parallelism internally for better
    /// performance and lower latency at the cost of lower CPU efficiency and higher memory usage
    #[cfg(feature = "parallel")]
    pub fn create_proofs_parallel(seed: Seed) -> Box<Proofs<K>> {
        let table_1 = Table::<K, 1>::create_parallel(seed);
        let (table_2, _) = Table::<K, 2>::create_parallel(table_1);
        let (table_3, table_2) = Table::<K, 3>::create_parallel(table_2);
        let (table_4, table_3) = Table::<K, 4>::create_parallel(table_3);
        let (table_5, table_4) = Table::<K, 5>::create_parallel(table_4);
        let (table_6, table_5) = Table::<K, 6>::create_parallel(table_5);
        let (table_6_proof_targets, table_6) =
            Table::<K, 7>::create_proof_targets_parallel(table_6);

        let mut proofs = Box::<Proofs<K>>::new_uninit();
        // SAFETY: Contents is `MaybeUninit`
        let mut targets = unsafe {
            Box::<[MaybeUninit<[Position; 2]>; const { Record::NUM_CHUNKS }]>::new_uninit()
                .assume_init()
        };
        {
            let (found_proofs, proofs) = Proofs::<K>::split_uninit(&mut proofs);

            // Deciding which s-buckets have a proof is cheap, so it is done sequentially, leaving
            // only the expensive part below to do in parallel
            let targets =
                Self::collect_proof_targets(&table_6_proof_targets, found_proofs, &mut targets);

            // Work items here are large enough that `rayon::broadcast()` with manual batching (as
            // used elsewhere in this crate) measures the same, so the safe version is used
            proofs
                .par_iter_mut()
                .zip(targets)
                .for_each(|(proof, &table_6_proof_targets)| {
                    proof.write(if table_6_proof_targets == [Position::ZERO; 2] {
                        Proofs::<K>::PLACEHOLDER_PROOF
                    } else {
                        Self::find_proof_raw_internal(
                            &table_2,
                            &table_3,
                            &table_4,
                            &table_5,
                            &table_6,
                            table_6_proof_targets,
                        )
                    });
                });
        }

        // SAFETY: `Proofs::split_uninit()` initialized `found_proofs`, and a proof was written for
        // each of `Record::NUM_CHUNKS` collected targets
        unsafe { proofs.assume_init() }
    }

    /// Collect targets in the last table for s-buckets that have a proof, which is the cheap
    /// sequential part of [`Self::create_proofs_parallel()`].
    ///
    /// Exactly [`Record::NUM_CHUNKS`] targets are collected, s-buckets that get
    /// [`Proofs::PLACEHOLDER_PROOF`] have `[Position::ZERO; 2]` as the target.
    #[cfg(feature = "parallel")]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn collect_proof_targets<'a>(
        table_6_proof_targets: &[[Position; 2]; const { Record::NUM_S_BUCKETS }],
        found_proofs: &mut [u8; Record::NUM_S_BUCKETS / u8::BITS as usize],
        targets: &'a mut [MaybeUninit<[Position; 2]>; const { Record::NUM_CHUNKS }],
    ) -> &'a [[Position; 2]] {
        let mut num_placeholder_proofs = num_placeholder_proofs(table_6_proof_targets);
        let mut num_found_proofs = 0_usize;

        'outer: for (table_6_proof_targets, found_proofs) in table_6_proof_targets
            .as_chunks::<{ u8::BITS as usize }>()
            .0
            .iter()
            .zip(found_proofs)
        {
            for (proof_offset, table_6_proof_targets) in table_6_proof_targets.iter().enumerate() {
                if table_6_proof_targets == &[Position::ZERO; 2] {
                    let Some(remaining) = num_placeholder_proofs.checked_sub(1) else {
                        continue;
                    };
                    num_placeholder_proofs = remaining;
                }

                *found_proofs |= 1 << proof_offset;

                // TODO: Remove once https://github.com/rust-lang/rust/issues/162834 is resolved
                // SAFETY: The loop is stopped as soon as `Record::NUM_CHUNKS` targets are collected
                unsafe {
                    hint::assert_unchecked(num_found_proofs < Record::NUM_CHUNKS);
                }
                targets[num_found_proofs].write(*table_6_proof_targets);
                num_found_proofs += 1;

                if num_found_proofs == Record::NUM_CHUNKS {
                    break 'outer;
                }
            }
        }

        // Targets and placeholders add up to at least `Record::NUM_CHUNKS`
        debug_assert_eq!(num_found_proofs, Record::NUM_CHUNKS);

        // SAFETY: Targets and placeholders add up to at least `Record::NUM_CHUNKS`, so all
        // elements were initialized above
        unsafe { targets.assume_init_ref() }
    }

    /// Find proof of space quality for a given challenge
    #[cfg(all(feature = "alloc", any(feature = "full-chiapos", test)))]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    pub fn find_quality<'a>(
        &'a self,
        challenge: &'a Challenge,
    ) -> impl Iterator<Item = Quality> + 'a {
        let last_5_challenge_bits = challenge[challenge.len() - 1] & 0b0001_1111;

        let first_k_challenge_bits = u32::from_be_bytes(
            challenge[..size_of::<u32>()]
                .try_into()
                .expect("Challenge is known to statically have enough bytes; qed"),
        ) >> (u32::BITS as usize - usize::from(K));

        // SAFETY: Bucket range is by definition in bounds
        let bucket = unsafe {
            self.table_7
                .buckets()
                .get_unchecked(Y::bucket_range_from_first_k_bits(first_k_challenge_bits))
        };
        // Iterate just over elements that are matching `first_k_challenge_bits` prefix
        bucket
            .iter()
            .flat_map(move |positions| {
                positions
                    .iter()
                    .take_while(|&&(position, _y)| position != Position::SENTINEL)
                    .filter(move |&&(_position, y)| y.first_k_bits() == first_k_challenge_bits)
            })
            .map(move |&(position, _y)| {
                // SAFETY: Internally generated positions that come from the parent table
                let positions = unsafe { self.table_7.position(position) };
                // SAFETY: Internally generated positions that come from the parent table
                let positions = unsafe {
                    self.table_6
                        .position(pick_position(positions, last_5_challenge_bits, 6))
                };
                // SAFETY: Internally generated positions that come from the parent table
                let positions = unsafe {
                    self.table_5
                        .position(pick_position(positions, last_5_challenge_bits, 5))
                };
                // SAFETY: Internally generated positions that come from the parent table
                let positions = unsafe {
                    self.table_4
                        .position(pick_position(positions, last_5_challenge_bits, 4))
                };
                // SAFETY: Internally generated positions that come from the parent table
                let positions = unsafe {
                    self.table_3
                        .position(pick_position(positions, last_5_challenge_bits, 3))
                };
                // SAFETY: Internally generated positions that come from the parent table
                let [left_position, right_position] = unsafe {
                    self.table_2
                        .position(pick_position(positions, last_5_challenge_bits, 2))
                };

                // X matches position
                let left_x = X::from(u32::from(left_position));
                let right_x = X::from(u32::from(right_position));

                let mut hasher = Sha256::new();
                hasher.update(challenge);
                let left_right_xs = (u64::from(left_x) << (u64::BITS as usize - usize::from(K)))
                    | (u64::from(right_x) << (u64::BITS as usize - usize::from(K * 2)));
                hasher.update(
                    &left_right_xs.to_be_bytes()
                        [..(usize::from(K) * 2).div_ceil(u8::BITS as usize)],
                );
                hasher.finalize().into()
            })
    }

    /// Similar to `Self::find_proof()`, but takes the first `k` challenge bits in the least
    /// significant bits of `u32` as a challenge instead
    #[cfg(feature = "alloc")]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    pub fn find_proof_raw(
        &self,
        first_k_challenge_bits: u32,
    ) -> impl Iterator<Item = [u8; PROOF_SIZE::<K>]> + '_ {
        // Iterate just over elements that are matching `first_k_challenge_bits` prefix
        self.table_7
            .buckets()
            .get(Y::bucket_range_from_first_k_bits(first_k_challenge_bits))
            .unwrap_or(&[])
            .iter()
            .flat_map(move |positions| {
                positions
                    .iter()
                    .take_while(|&&(position, _y)| position != Position::SENTINEL)
                    .filter(move |&&(_position, y)| y.first_k_bits() == first_k_challenge_bits)
            })
            .map(move |&(position, _y)| {
                // SAFETY: Internally generated positions that come from the parent table
                let table_6_proof_targets = unsafe { self.table_7.position(position) };

                Self::find_proof_raw_internal(
                    &self.table_2,
                    &self.table_3,
                    &self.table_4,
                    &self.table_5,
                    &self.table_6,
                    table_6_proof_targets,
                )
            })
    }

    #[cfg(feature = "alloc")]
    #[inline(always)]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn find_proof_raw_internal(
        table_2: &PrunedTable<K, 2>,
        table_3: &PrunedTable<K, 3>,
        table_4: &PrunedTable<K, 4>,
        table_5: &PrunedTable<K, 5>,
        table_6: &PrunedTable<K, 6>,
        table_6_proof_targets: [Position; 2],
    ) -> [u8; PROOF_SIZE::<K>] {
        let mut proof = [0u8; _];

        // Positions are expanded one table at a time rather than by walking the tree of positions
        // depth-first. All lookups within a single table are independent of each other, which
        // allows many of these cache misses to be in flight at the same time instead of waiting
        // for each other. This mirrors [`Self::verify_only_raw()`], which walks the same tree in
        // the opposite direction a table at a time for the same reason.
        let positions = expand_positions(table_6_proof_targets, |position| {
            // SAFETY: Internally generated positions that come from the parent table
            unsafe { table_6.position(position) }
        });
        let positions = expand_positions(positions, |position| {
            // SAFETY: Internally generated positions that come from the parent table
            unsafe { table_5.position(position) }
        });
        let positions = expand_positions(positions, |position| {
            // SAFETY: Internally generated positions that come from the parent table
            unsafe { table_4.position(position) }
        });
        let positions = expand_positions(positions, |position| {
            // SAFETY: Internally generated positions that come from the parent table
            unsafe { table_3.position(position) }
        });
        let positions = expand_positions(positions, |position| {
            // SAFETY: Internally generated positions that come from the parent table
            unsafe { table_2.position(position) }
        });

        positions
            .iter()
            .map(|&position| {
                // X matches position
                X::from(u32::from(position))
            })
            .enumerate()
            .for_each(|(offset, x)| {
                let x_offset_in_bits = usize::from(K) * offset;
                // Collect bytes where bits of `x` will be written
                let proof_bytes = &mut proof[x_offset_in_bits / u8::BITS as usize..]
                    [..(x_offset_in_bits % u8::BITS as usize + usize::from(K))
                        .div_ceil(u8::BITS as usize)];

                // Bits of `x` already shifted to the correct location as they will appear
                // in `proof`
                let x_shifted = u32::from(x)
                    << (u32::BITS as usize
                        - (usize::from(K) + x_offset_in_bits % u8::BITS as usize));

                // TODO: Store proofs in words, like GPU version does
                // Copy `x` bits into proof
                x_shifted
                    .to_be_bytes()
                    .iter()
                    .zip(proof_bytes)
                    .for_each(|(from, to)| {
                        *to |= from;
                    });
            });

        proof
    }

    /// Find proof of space for a given challenge
    #[cfg(all(feature = "alloc", any(feature = "full-chiapos", test)))]
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    pub fn find_proof(
        &self,
        first_challenge_bytes: [u8; 4],
    ) -> impl Iterator<Item = [u8; PROOF_SIZE::<K>]> + '_ {
        let first_k_challenge_bits =
            u32::from_be_bytes(first_challenge_bytes) >> (u32::BITS as usize - usize::from(K));

        self.find_proof_raw(first_k_challenge_bits)
    }

    /// Similar to `Self::verify()`, but takes the first `k` challenge bits in the least significant
    /// bits of `u32` as a challenge instead and doesn't compute quality
    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    pub fn verify_only_raw(
        seed: &Seed,
        first_k_challenge_bits: u32,
        proof_of_space: &[u8; PROOF_SIZE::<K>],
    ) -> bool {
        let ys_and_metadata = array::from_fn::<_, 64, _>(|offset| {
            let mut pre_x_bytes = 0u64.to_be_bytes();
            let offset_in_bits = usize::from(K) * offset;
            let bytes_to_copy =
                (offset_in_bits % u8::BITS as usize + usize::from(K)).div_ceil(u8::BITS as usize);
            // Copy full bytes that contain bits of `x`
            pre_x_bytes[..bytes_to_copy].copy_from_slice(
                &proof_of_space[offset_in_bits / u8::BITS as usize..][..bytes_to_copy],
            );
            // Extract `pre_x` whose last `K` bits start with `x`
            let pre_x = u64::from_be_bytes(pre_x_bytes)
                >> (u64::BITS as usize - (usize::from(K) + offset_in_bits % u8::BITS as usize));
            // Convert to the desired type and clear extra bits
            let x = X::from(pre_x as u32 & (u32::MAX >> (u32::BITS as usize - usize::from(K))));

            let y = compute_f1::<K>(x, seed);

            (y, Metadata::from(x))
        });

        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<2, 1, 64>(&ys_and_metadata, &mut next_ys_and_metadata);
        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<3, 2, 32>(ys_and_metadata, &mut next_ys_and_metadata);
        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<4, 3, 16>(ys_and_metadata, &mut next_ys_and_metadata);
        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<5, 4, 8>(ys_and_metadata, &mut next_ys_and_metadata);
        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<6, 5, 4>(ys_and_metadata, &mut next_ys_and_metadata);
        let mut next_ys_and_metadata = [MaybeUninit::uninit(); _];
        let ys_and_metadata =
            Self::collect_ys_and_metadata::<7, 6, 2>(ys_and_metadata, &mut next_ys_and_metadata);

        let Some((y, _metadata)) = ys_and_metadata.first() else {
            return false;
        };

        // Check if the first K bits of `y` match
        y.first_k_bits() == first_k_challenge_bits
    }

    /// Verify proof of space for a given seed and challenge
    // TODO: `no_panic::no_panic` can't prove lack of panics in `sha2`
    // #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    #[cfg(any(feature = "full-chiapos", test))]
    pub fn verify(
        seed: &Seed,
        challenge: &Challenge,
        proof_of_space: &[u8; PROOF_SIZE::<K>],
    ) -> Option<Quality> {
        let first_k_challenge_bits =
            u32::from_be_bytes([challenge[0], challenge[1], challenge[2], challenge[3]])
                >> (u32::BITS as usize - usize::from(K));

        if !Self::verify_only_raw(seed, first_k_challenge_bits, proof_of_space) {
            return None;
        }

        let last_5_challenge_bits = challenge[challenge.len() - 1] & 0b0001_1111;

        let mut quality_index = 0_usize.to_be_bytes();
        quality_index[0] = last_5_challenge_bits;
        let quality_index = usize::from_be_bytes(quality_index);

        // NOTE: this works correctly but may overflow if `quality_index` is changed to
        // not be zero-initialized anymore
        let left_right_xs_bit_offset = quality_index * usize::from(K * 2);
        // Collect `left_x` and `right_x` bits, potentially with extra bits at the beginning
        // and the end
        let left_right_xs_bytes = &proof_of_space[left_right_xs_bit_offset / u8::BITS as usize..]
            [..(left_right_xs_bit_offset % u8::BITS as usize + usize::from(K * 2))
                .div_ceil(u8::BITS as usize)];

        let mut left_right_xs = 0u64.to_be_bytes();
        left_right_xs[..left_right_xs_bytes.len()].copy_from_slice(left_right_xs_bytes);
        // Move `left_x` and `right_x` bits to most significant bits
        let left_right_xs =
            u64::from_be_bytes(left_right_xs) << (left_right_xs_bit_offset % u8::BITS as usize);
        // Clear extra bits
        let left_right_xs_mask = u64::MAX << (u64::BITS as usize - usize::from(K * 2));
        let left_right_xs = left_right_xs & left_right_xs_mask;

        let mut hasher = Sha256::new();
        hasher.update(challenge);
        hasher
            .update(&left_right_xs.to_be_bytes()[..usize::from(K * 2).div_ceil(u8::BITS as usize)]);
        Some(hasher.finalize().into())
    }

    #[cfg_attr(feature = "no-panic", no_panic::no_panic)]
    fn collect_ys_and_metadata<
        'a,
        const TABLE_NUMBER: u8,
        const PARENT_TABLE_NUMBER: u8,
        const N: usize,
    >(
        ys_and_metadata: &[(Y, Metadata<K, PARENT_TABLE_NUMBER>)],
        next_ys_and_metadata: &'a mut [MaybeUninit<(Y, Metadata<K, TABLE_NUMBER>)>; N],
    ) -> &'a [(Y, Metadata<K, TABLE_NUMBER>)] {
        let mut next_offset = 0_usize;
        for &[(left_y, left_metadata), (right_y, right_metadata)] in
            ys_and_metadata.as_chunks::<2>().0
        {
            if !has_match(left_y, right_y) {
                continue;
            }

            // SAFETY: Inputs are limited to `N * 2` elements, and at most one match is produced for
            // every two of them
            unsafe {
                hint::assert_unchecked(next_offset < N);
            }
            next_ys_and_metadata[next_offset].write(compute_fn::<
                K,
                TABLE_NUMBER,
                PARENT_TABLE_NUMBER,
            >(
                left_y, left_metadata, right_metadata
            ));
            next_offset += 1;
        }

        // TODO: Remove once https://github.com/rust-lang/rust/issues/162834 is resolved
        // SAFETY: Inputs are limited to `N * 2` elements, and at most one match is produced for
        // every two of them
        unsafe {
            hint::assert_unchecked(next_offset <= N);
        }

        // SAFETY: Initialized `next_offset` elements
        unsafe { next_ys_and_metadata[..next_offset].assume_init_ref() }
    }
}

macro_rules! impl_supported {
    ($($k: expr$(,)? )*) => {
        $(
impl SupportedKValue for Tables<$k> {}
        )*
    }
}

// Only these k values are supported by the current implementation
#[cfg(feature = "full-chiapos")]
impl_supported!(15, 16, 18, 19, 21, 22, 23, 24, 25);
#[cfg(any(feature = "full-chiapos", test))]
impl_supported!(17);
impl_supported!(20);
