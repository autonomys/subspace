//! Tests translated into Rust from
//! https://github.com/Chia-Network/chiapos/blob/a2049c5367fe60930533a995f7ffded538f04dc4/tests/test.cpp

use crate::chiapos::Seed;
#[cfg(feature = "alloc")]
use crate::chiapos::constants::{NUM_TABLES, PARAM_M};
use crate::chiapos::constants::{PARAM_B, PARAM_BC, PARAM_C, PARAM_EXT};
#[cfg(feature = "alloc")]
use crate::chiapos::table::types::Position;
use crate::chiapos::table::types::{Metadata, X, Y};
#[cfg(feature = "alloc")]
use crate::chiapos::table::{
    NUM_BUCKETS, REDUCED_BUCKET_SIZE, REDUCED_MATCHES_COUNT, Table, bucket_size_upper_bound,
    find_matches_in_buckets,
};
use crate::chiapos::table::{
    TABLE_1_YS_BATCH_SIMD, compute_f1, compute_f1_simd, compute_fn, compute_fn_simd, has_match,
};
#[cfg(feature = "alloc")]
use alloc::collections::BTreeMap;
#[cfg(feature = "alloc")]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
#[cfg(feature = "alloc")]
use core::f64::consts::SQRT_2;
#[cfg(feature = "alloc")]
use core::mem::MaybeUninit;
use core::simd::prelude::*;
#[cfg(feature = "alloc")]
use subspace_core_primitives::pieces::Record;
#[cfg(feature = "alloc")]
use subspace_core_primitives::pos::PosProof;

/// Chia does this for some reason 🤷
fn to_chia_seed(seed: &Seed) -> Seed {
    let mut chia_seed = [1u8; 32];
    chia_seed[1..].copy_from_slice(&seed[..31]);
    chia_seed
}

#[test]
fn test_compute_f1_k25() {
    const K: u8 = 25;
    let seed = to_chia_seed(&[
        0, 2, 3, 4, 5, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 2, 3, 41, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 11, 15, 16,
    ]);

    let xs = [525, 526, 625_u32];
    let expected_ys = [2_016_650_816, 2_063_162_112, 1_930_299_520_u32];

    for (x, expected_y) in xs.into_iter().zip(expected_ys) {
        let x = X::from(x);
        let y = compute_f1::<K>(x, &seed);
        assert_eq!(y, Y::from(expected_y));

        // Make sure SIMD matches non-SIMD version
        let mut partial_ys = [0; TABLE_1_YS_BATCH_SIMD::<K>];
        let starts_with_partial_y_bits = y.first_k_bits() << (u32::BITS - u32::from(K));
        partial_ys[..size_of::<u32>()].copy_from_slice(&starts_with_partial_y_bits.to_be_bytes());
        let y = compute_f1_simd::<K>(Simd::splat(x.into()), &partial_ys);
        assert_eq!(y[0], Y::from(expected_y));
    }
}

#[test]
fn test_compute_f1_k22() {
    const K: u8 = 22;
    let seed = to_chia_seed(&[
        0, 2, 3, 4, 5, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 2, 3, 41, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 11, 15, 16,
    ]);

    let xs = [1_837_491, 1_837_491 + 1, 1_837_491 + 2, 1_837_491 + 255_u32];
    let expected_ys = [105_738_140, 192_213_404, 64_977_628, 91_711_644_u32];

    for (x, expected_y) in xs.into_iter().zip(expected_ys) {
        let x = X::from(x);
        let y = compute_f1::<K>(x, &seed);
        assert_eq!(y, Y::from(expected_y));

        // Make sure SIMD matches non-SIMD version
        let mut partial_ys = [0; TABLE_1_YS_BATCH_SIMD::<K>];
        let starts_with_partial_y_bits = y.first_k_bits() << (u32::BITS - u32::from(K));
        partial_ys[..size_of::<u32>()].copy_from_slice(&starts_with_partial_y_bits.to_be_bytes());
        let y = compute_f1_simd::<K>(Simd::splat(x.into()), &partial_ys);
        assert_eq!(y[0], Y::from(expected_y));
    }
}

fn check_match(yl: u32, yr: u32) -> bool {
    let param_b = u64::from(PARAM_B);
    let param_c = u64::from(PARAM_C);
    let param_bc = u64::from(PARAM_BC);
    let yl = u64::from(yl);
    let yr = u64::from(yr);

    let bl = yl / param_bc;
    let br = yr / param_bc;
    if bl + 1 != br {
        // Buckets don't match
        return false;
    }

    let lp = (yl % param_bc) / param_c;
    let rp = (yr % param_bc) / param_c;
    let lc = (yl % param_bc) % param_c;
    let rc = (yr % param_bc) % param_c;

    for m in 0..(1 << PARAM_EXT) {
        if rp % param_b == (lp + m) % param_b {
            let mut c_diff = 2 * m + bl % 2;
            c_diff *= c_diff;

            if rc == (lc + c_diff) % param_c {
                return true;
            }
        }
    }

    false
}

#[test]
#[cfg_attr(miri, ignore)]
fn test_has_match() {
    // Both parities of the left bucket, every possible `r` of the right bucket. Only the next
    // bucket can contain matches, the previous, the same and the one after the next bucket are
    // checked to never match.
    for left_bucket_index in [1_u32, 2] {
        for right_bucket_index in left_bucket_index - 1..=left_bucket_index + 2 {
            for left_r in (0..u32::from(PARAM_BC)).step_by(997) {
                let left_y = left_bucket_index * u32::from(PARAM_BC) + left_r;

                for right_r in 0..u32::from(PARAM_BC) {
                    let right_y = right_bucket_index * u32::from(PARAM_BC) + right_r;

                    assert_eq!(
                        has_match(Y::from(left_y), Y::from(right_y)),
                        check_match(left_y, right_y),
                        "left_y {left_y}, right_y {right_y}"
                    );
                }
            }
        }
    }
}

// TODO: This test should be rewritten into something more readable, currently it is more or less
//  direct translation from C++
#[cfg(feature = "alloc")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_matches() {
    const K: u8 = 12;
    let seed = to_chia_seed(&[
        20, 2, 5, 4, 51, 52, 23, 84, 91, 10, 111, 12, 13, 24, 151, 16, 228, 211, 254, 45, 92, 198,
        204, 10, 9, 10, 11, 129, 139, 171, 15, 18,
    ]);

    let mut bucket_ys = BTreeMap::<usize, Vec<_>>::new();
    let mut x = X::from(0);
    for _ in 0..=1u32 << (K - 4) {
        for _ in 0..16u8 {
            let y = compute_f1::<K>(x, &seed);
            let bucket_index = usize::from(y) / usize::from(PARAM_BC);

            bucket_ys.entry(bucket_index).or_default().push(y);

            if x + X::from(1) > X::from((1 << K) - 1) {
                break;
            }

            x += X::from(1);
        }

        if x + X::from(1) > X::from((1 << K) - 1) {
            break;
        }
    }

    let bucket_ys = bucket_ys.into_values().collect::<Vec<_>>();
    let mut total_matches = 0_usize;
    for (left_bucket_index, [left_bucket_ys, right_bucket_ys]) in
        bucket_ys.array_windows::<2>().enumerate()
    {
        let mut left_bucket = [(Position::SENTINEL, Y::SENTINEL); _];
        assert!(left_bucket_ys.len() <= left_bucket.len());
        for ((output, &y), index) in left_bucket
            .iter_mut()
            .zip(left_bucket_ys)
            .zip(0..left_bucket_ys.len())
        {
            let position = Position::from(index as u32);
            *output = (position, y);
        }
        let mut right_bucket = [(Position::SENTINEL, Y::SENTINEL); _];
        assert!(right_bucket_ys.len() <= right_bucket.len());
        for ((output, &y), index) in right_bucket
            .iter_mut()
            .zip(right_bucket_ys)
            .zip((left_bucket_ys.len()..).take(right_bucket_ys.len()))
        {
            let position = Position::from(index as u32);
            *output = (position, y);
        }
        let parent_table_ys = left_bucket_ys
            .iter()
            .copied()
            .chain(right_bucket_ys.iter().copied())
            .collect::<Vec<_>>();

        let mut matches = [MaybeUninit::uninit(); _];
        // SAFETY: Positions correspond to `y`s
        let matches = unsafe {
            find_matches_in_buckets(
                left_bucket_index as u32,
                &left_bucket,
                &right_bucket,
                &mut matches,
            )
        };
        for m in matches {
            let yl = u32::from(parent_table_ys[usize::from(m.left_position)]);
            let yr = u32::from(parent_table_ys[usize::from(m.right_position)]);

            assert!(check_match(yl, yr));
            total_matches += 1;
        }
    }

    assert!(
        total_matches > (1 << K) / 2,
        "total_matches {total_matches}"
    );
    assert!(
        total_matches < (1 << K) * 2,
        "total_matches {total_matches}"
    );
}

fn verify_fn<const K: u8, const TABLE_NUMBER: u8, const PARENT_TABLE_NUMBER: u8>(
    left_metadata: u128,
    right_metadata: u128,
    y: u32,
    y_output_expected: u32,
    metadata_expected: u128,
) {
    let (y_output, metadata) = compute_fn::<K, TABLE_NUMBER, PARENT_TABLE_NUMBER>(
        Y::from(y),
        Metadata::from(left_metadata),
        Metadata::from(right_metadata),
    );
    assert_eq!(y_output, Y::from(y_output_expected));
    if metadata_expected != 0 {
        assert_eq!(metadata, Metadata::from(metadata_expected));
    }

    let (y_outputs, metadatas) = compute_fn_simd::<K, TABLE_NUMBER, PARENT_TABLE_NUMBER>(
        [Y::from(y); _],
        [Metadata::from(left_metadata); _],
        [Metadata::from(right_metadata); _],
    );
    let y_outputs = Y::array_from_repr(y_outputs.to_array());
    assert_eq!([y_output; _], y_outputs);
    if metadata_expected != 0 {
        assert_eq!([metadata; _], metadatas);
    }
}

#[test]
fn test_verify_fn() {
    const K: u8 = 16;

    verify_fn::<K, 2, 1>(0x44cb, 0x204f, 0x20_a61a, 0x2a_f546, 0x44cb_204f);
    verify_fn::<K, 2, 1>(0x3c5f, 0xfda9, 0x39_88ec, 0x15_293b, 0x3c5f_fda9);
    verify_fn::<K, 3, 2>(
        0x35bf_992d,
        0x7ce4_2c82,
        0x31_e541,
        0xf_73b3,
        0x35bf_992d_7ce4_2c82,
    );
    verify_fn::<K, 3, 2>(
        0x7204_e52d,
        0xf1fd_42a2,
        0x28_a188,
        0x3f_b0b5,
        0x7204_e52d_f1fd_42a2,
    );
    verify_fn::<K, 4, 3>(
        0x5b6_e6e3_07d4_bedc,
        0x8a9a_021e_a648_a7dd,
        0x30_cb4c,
        0x1_1ad5,
        0xd4bd_0b14_4fc2_6138,
    );
    verify_fn::<K, 4, 3>(
        0xb9d1_79e0_6c0f_d4f5,
        0xf06d_3fef_7019_66a0,
        0x1d_d5b6,
        0xe_69a2,
        0xd021_15f5_1200_9d4d,
    );
    verify_fn::<K, 5, 4>(
        0xc2cd_789a_3802_08a9,
        0x1999_9e3f_a46d_6753,
        0x25_f01e,
        0x1f_22bd,
        0xabe4_2304_0a33,
    );
    verify_fn::<K, 5, 4>(
        0xbe3e_dc0a_1ef2_a4f0,
        0x4da9_8f1d_3099_fdf5,
        0x3f_eb18,
        0x31_501e,
        0x7300_a3a0_3ac5,
    );
    verify_fn::<K, 6, 5>(
        0xc965_815a_47c5,
        0xf5e0_08d6_af57,
        0x1f_121a,
        0x1c_abbe,
        0xc8cc_6947,
    );
    verify_fn::<K, 6, 5>(
        0xd420_677f_6cbd,
        0x5894_aa2c_a1af,
        0x2e_fde9,
        0xc_2121,
        0x421b_b8ec,
    );
    verify_fn::<K, 7, 6>(0x5fec_898f, 0x8228_3d15, 0x14_f410, 0x24_c3c2, 0x0);
    verify_fn::<K, 7, 6>(0x64ac_5db9, 0x792_3986, 0x5_90fd, 0x1c_74a2, 0x0);
}

/// [`bucket_size_upper_bound()`] must hold according to tail probabilities summed directly, and
/// must not hold for one element less
#[cfg(feature = "alloc")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_bucket_size_upper_bound() {
    fn tail_probability(num_elements: usize, bucket_probability: f64, bucket_size: usize) -> f64 {
        let mut probability = (0..num_elements).fold(1.0, |probability, _| {
            probability * (1.0 - bucket_probability)
        });
        let mut tail_probability = 0.0;
        for num_in_bucket in 0..num_elements {
            if num_in_bucket > bucket_size {
                tail_probability += probability;
                if probability < tail_probability * 1e-20 {
                    break;
                }
            }
            probability *= (num_elements - num_in_bucket) as f64 / (num_in_bucket + 1) as f64
                * bucket_probability
                / (1.0 - bucket_probability);
        }
        tail_probability
    }

    for (k, security_bits) in [(15, 40), (20, 128)] {
        let bucket_size = bucket_size_upper_bound(k, security_bits);

        let num_elements = 1_usize << k;
        let num_values = 1_u64 << (k + PARAM_EXT);
        let bucket_probability = f64::from(PARAM_BC) / num_values as f64;
        let num_buckets = num_values.div_ceil(u64::from(PARAM_BC));
        let max_tail_probability = 2.0_f64.powi(-i32::from(security_bits)) / num_buckets as f64;

        assert!(
            tail_probability(num_elements, bucket_probability, bucket_size) <= max_tail_probability,
            "k {k}, security bits {security_bits}, bucket size {bucket_size}"
        );
        assert!(
            tail_probability(num_elements, bucket_probability, bucket_size - 1)
                > max_tail_probability,
            "k {k}, security bits {security_bits}, bucket size {bucket_size}"
        );
    }
}

/// Estimates how rarely fewer s-buckets have a proof than there are record chunks, in which case
/// placeholder proofs are used, and checks that it stays rare with the current
/// [`REDUCED_BUCKET_SIZE`] and [`REDUCED_MATCHES_COUNT`].
///
/// Each table has about `2^K` entries in expectation, but the expected number of matches between
/// two buckets is proportional to the product of their sizes, so relative to `2^K` the size of the
/// next table is roughly the square of the size of the current one. Any shortfall, whether from
/// truncation or by chance, therefore roughly doubles with every table.
///
/// The expected sizes are computed table by table, with bucket sizes and numbers of matches
/// following the Poisson distribution and truncated like the real implementation does. On top of
/// that, the size of each table deviates from its expected value by about the square root of the
/// size, which is doubled by every following table. Entries of the last table are distributed over
/// s-buckets uniformly, so with `x` entries per s-bucket on average, the expected fraction of
/// s-buckets with a proof is `1 - e^-x`.
///
/// For `K = 20` this estimates the last table to be about 0.889 of `2^K` with a standard deviation
/// of the logarithm of about 0.037, and too few proofs about once in `2^37` seeds. Measured on
/// about 2000 seeds, the size of the last table was 0.886 of `2^K` with a standard deviation of the
/// logarithm of 0.033 (some of the deviation is absorbed by truncation), which corresponds to about
/// once in `2^44` seeds, so the estimate is conservative. Neither gets anywhere close to `2^-128`,
/// not even without truncation, which is why missing proofs are handled explicitly.
#[cfg(feature = "alloc")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_proofs_lower_bound() {
    /// Approximate `log2` of the probability of too few proofs below which the test fails
    const MIN_FAILURE_BITS: f64 = 36.0;

    /// `E[min(M, cap)]` for `M` following the Poisson distribution with `mean`
    fn poisson_truncated_mean(mean: f64, cap: usize) -> f64 {
        let mut probability = (-mean).exp();
        let mut probability_above = 1.0 - probability;
        let mut truncated_mean = 0.0;
        for value in 1..=cap {
            truncated_mean += probability_above;
            probability *= mean / value as f64;
            probability_above -= probability;
        }
        truncated_mean
    }

    /// Poisson probabilities with `mean` for all values that are not negligible
    fn poisson_probabilities(mean: f64) -> Vec<(usize, f64)> {
        let mut probability = (-mean).exp();
        let mut probabilities = Vec::new();
        for value in 0.. {
            if probability > 1e-15 {
                probabilities.push((value, probability));
            } else if value as f64 > mean {
                break;
            }
            probability *= mean / (value + 1) as f64;
        }
        probabilities
    }

    const K: u8 = PosProof::K;
    let num_buckets = NUM_BUCKETS::<K>;
    // Expected number of entries in a full bucket of a table with `2^K` entries
    let full_bucket_mean = f64::from(PARAM_BC) / f64::from(1_u32 << PARAM_EXT);
    // The last bucket covers only a part of the range of `y` values
    let last_bucket_fraction = ((1_u64 << (K + PARAM_EXT))
        - (num_buckets as u64 - 1) * u64::from(PARAM_BC)) as f64
        / f64::from(PARAM_BC);
    // Probability of an entry from the left bucket matching a particular entry from the right one
    let match_probability = f64::from(PARAM_M) / f64::from(PARAM_BC);

    // Sizes of tables relative to `2^K`, the first table has exactly `2^K` entries
    let mut table_sizes = vec![1.0_f64];
    for _ in 1..NUM_TABLES {
        let bucket_mean = full_bucket_mean * table_sizes.last().unwrap();
        let bucket_sizes = poisson_probabilities(bucket_mean)
            .into_iter()
            .map(|(size, probability)| (size.min(REDUCED_BUCKET_SIZE), probability))
            .collect::<Vec<_>>();

        let mut pair_matches_mean = 0.0;
        for &(left_size, left_probability) in &bucket_sizes {
            for &(right_size, right_probability) in &bucket_sizes {
                let matches_mean = (left_size * right_size) as f64 * match_probability;
                pair_matches_mean += left_probability
                    * right_probability
                    * poisson_truncated_mean(matches_mean, REDUCED_MATCHES_COUNT);
            }
        }
        let left_size_mean = bucket_sizes
            .iter()
            .map(|&(size, probability)| size as f64 * probability)
            .sum::<f64>();
        // The last pair has a partial right bucket, which is too small to be truncated
        let last_pair_matches_mean =
            left_size_mean * bucket_mean * last_bucket_fraction * match_probability;

        let next_table_size = (num_buckets - 2) as f64 * pair_matches_mean + last_pair_matches_mean;
        table_sizes.push(next_table_size / f64::from(1_u32 << K));
    }
    let last_table_size = *table_sizes.last().unwrap();

    // Each table deviates from its expected size by about the square root of the size, which is
    // doubled by every following table
    let mut log_variance = table_sizes
        .iter()
        .skip(1)
        .rev()
        .zip((0..).map(|power| 4.0_f64.powi(power)))
        .map(|(&table_size, factor)| factor / (table_size * f64::from(1_u32 << K)))
        .sum::<f64>();

    let num_s_buckets = Record::NUM_S_BUCKETS as f64;
    // Fewer proofs than this is a failure
    let min_last_table_size = -(1.0 - Record::NUM_CHUNKS as f64 / num_s_buckets).ln();
    // The number of s-buckets with a proof varies on its own too, which is converted to the
    // deviation of the logarithm of the size of the last table that has the same effect
    {
        let empty_fraction = (-min_last_table_size).exp();
        let variance = num_s_buckets * empty_fraction * (1.0 - empty_fraction);
        let sensitivity = num_s_buckets * min_last_table_size * empty_fraction;
        log_variance += variance / (sensitivity * sensitivity);
    }

    let deviations = (last_table_size.ln() - min_last_table_size.ln()) / log_variance.sqrt();
    let failure_bits = -(0.5 * (deviations / SQRT_2).erfc()).log2();

    assert!(
        failure_bits >= MIN_FAILURE_BITS,
        "Too few proofs about once in 2^{failure_bits} seeds, table sizes {table_sizes:?}"
    );
}

// The size of tables other than the first one is data-dependent and can exceed `2^K`
#[cfg(feature = "alloc")]
#[test]
#[cfg_attr(miri, ignore)]
fn table_exceeds_2_pow_k() {
    const K: u8 = 20;
    let seed = [64; 32];

    let table_1 = Table::<K, 1>::create(seed);

    let table_2_size = table_1
        .buckets()
        .array_windows()
        .zip(0..)
        .map(|([left_bucket, right_bucket], left_bucket_index)| {
            let mut matches = [MaybeUninit::uninit(); _];
            // SAFETY: Buckets are taken from the table
            let matches = unsafe {
                find_matches_in_buckets(left_bucket_index, left_bucket, right_bucket, &mut matches)
            };
            matches.len().min(REDUCED_MATCHES_COUNT)
        })
        .sum::<usize>();
    assert!(table_2_size > 1 << K, "table_2_size {table_2_size}");

    let (table_2, _) = Table::<K, 2>::create(table_1);

    for (bucket_index, bucket) in table_2.buckets().iter().enumerate() {
        for &(position, y) in bucket {
            if position == Position::SENTINEL {
                continue;
            }

            // SAFETY: Non-sentinel position is taken from the table
            let (parent_positions, metadata) =
                unsafe { (table_2.position(position), table_2.metadata(position)) };
            // Positions in the first table are `x`s
            let [left_x, right_x] = parent_positions.map(|position| X::from(u32::from(position)));
            let left_y = compute_f1::<K>(left_x, &seed);
            let right_y = compute_f1::<K>(right_x, &seed);

            assert!(has_match(left_y, right_y), "bucket index {bucket_index}");
            assert_eq!(
                compute_fn::<K, 2, 1>(left_y, Metadata::from(left_x), Metadata::from(right_x)),
                (y, metadata),
                "bucket index {bucket_index}"
            );
        }
    }

    #[cfg(feature = "parallel")]
    {
        let (table_2_parallel, _) =
            Table::<K, 2>::create_parallel(Table::<K, 1>::create_parallel(seed));

        for (bucket_index, (bucket, bucket_parallel)) in table_2
            .buckets()
            .iter()
            .zip(table_2_parallel.buckets().iter())
            .enumerate()
        {
            for (&(position, y), &(position_parallel, y_parallel)) in
                bucket.iter().zip(bucket_parallel)
            {
                assert_eq!(y, y_parallel, "bucket index {bucket_index}");
                assert_eq!(
                    position == Position::SENTINEL,
                    position_parallel == Position::SENTINEL,
                    "bucket index {bucket_index}"
                );
                if position == Position::SENTINEL {
                    continue;
                }

                // SAFETY: Non-sentinel positions are taken from the tables
                unsafe {
                    assert_eq!(
                        table_2.position(position),
                        table_2_parallel.position(position_parallel),
                        "bucket index {bucket_index}"
                    );
                    assert_eq!(
                        table_2.metadata(position),
                        table_2_parallel.metadata(position_parallel),
                        "bucket index {bucket_index}"
                    );
                }
            }
        }
    }
}
