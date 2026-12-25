use crate::shader::types::PositionR;

// TODO: Replace this constant with usage of `PosProof::K` after
//  https://github.com/Rust-GPU/rust-gpu/pull/249 is merged
pub(super) const K: u8 = 20;
#[cfg(not(target_arch = "spirv"))]
const {
    assert!(K == subspace_core_primitives::pos::PosProof::K);
}
// TODO: Replace this constant with usage of `Record::NUM_S_BUCKETS` after
//  https://github.com/Rust-GPU/rust-gpu/pull/249 is merged
pub const NUM_S_BUCKETS: usize = 2usize.pow(16);
#[cfg(not(target_arch = "spirv"))]
const {
    assert!(NUM_S_BUCKETS == subspace_core_primitives::pieces::Record::NUM_S_BUCKETS);
}
// TODO: Replace this constant with usage of `Record::NUM_CHUNKS` after
//  https://github.com/Rust-GPU/rust-gpu/pull/249 is merged
/// Number of proofs that are necessary to encode a record
pub const NUM_CHUNKS: usize = 2usize.pow(15);
#[cfg(not(target_arch = "spirv"))]
const {
    assert!(NUM_CHUNKS == subspace_core_primitives::pieces::Record::NUM_CHUNKS);
}
/// Upper bound of the number of entries in a bucket, which must not be exceeded with overwhelming
/// probability since bucket contents are written without bounds checks.
///
/// The first table has exactly [`TABLE_1_SIZE`] entries, for which this is checked below. The size
/// of other tables is random. Up to `1.1 * TABLE_1_SIZE` entries this still holds with probability
/// of at least `1 - 2^-128`, and even for the largest possible size, where every pair of buckets
/// produces [`REDUCED_MATCHES_COUNT`] matches, with probability of at least `1 - 2^-123`.
///
/// Intentionally not a power of two. All buckets are filled at about the same rate, so with a
/// distance of 4096 bytes between them concurrent writes would mostly differ in higher bits of the
/// address, while GPUs may select a cache and memory channel using lower ones. AMD GPUs switch to
/// the next channel every 256 bytes, so the size of a bucket is an odd multiple of that. This way
/// adjacent buckets start in different channels and are still aligned to the cache line size.
pub const MAX_BUCKET_SIZE: usize = 544;
pub(super) const BUCKET_SIZE_UPPER_BOUND_SECURITY_BITS: u8 = 128;
/// Reducing bucket size for better performance.
///
/// Must be the same as on CPU. Smaller values make it more likely that fewer s-buckets have a
/// proof than there are record chunks, in which case the rest of the record is stored unencoded.
pub(super) const REDUCED_BUCKET_SIZE: usize = 272;
/// Reducing matches count for better performance.
///
/// Must be the same as on CPU. Smaller values make it more likely that fewer s-buckets have a
/// proof than there are record chunks, in which case the rest of the record is stored unencoded.
pub const REDUCED_MATCHES_COUNT: usize = 288;
/// PRNG extension parameter to avoid collisions
pub(super) const PARAM_EXT: u8 = 6;
pub(super) const PARAM_M: u16 = 1 << PARAM_EXT;
pub(super) const PARAM_B: u16 = 119;
pub(super) const PARAM_C: u16 = 127;
pub(super) const PARAM_BC: u16 = PARAM_B * PARAM_C;
pub(super) const NUM_TABLES: u8 = 7;
/// Size of the first table
pub const TABLE_1_SIZE: u32 = 1 << K;

/// Compute the size of `y` in bits
pub(super) const fn y_size_bits(k: u8) -> usize {
    k as usize + PARAM_EXT as usize
}

/// Number of buckets for a given `k`
pub(super) const fn num_buckets(k: u8) -> usize {
    2_usize
        .pow(y_size_bits(k) as u32)
        .div_ceil(PARAM_BC as usize)
}

pub const NUM_BUCKETS: usize = num_buckets(K);
// Buckets are matched with a sliding window of `2`, hence one less bucket exists
pub const NUM_MATCH_BUCKETS: usize = NUM_BUCKETS - 1;

/// Smallest bucket size that no bucket of the first table exceeds with probability of at least
/// `1 - 2^-security_bits`.
///
/// Each of `2^k` `y`s independently lands in any particular bucket with probability
/// `PARAM_BC / 2^(k + PARAM_EXT)`, see [`binomial_upper_bound()`].
// TODO: Reuse code from `ab-proof-of-space` after https://github.com/Rust-GPU/rust-gpu/pull/249 and
//  https://github.com/Rust-GPU/rust-gpu/discussions/301
pub(super) const fn bucket_size_upper_bound(k: u8, security_bits: u8) -> usize {
    binomial_upper_bound(
        1 << k,
        PARAM_BC as f64 / (1_u64 << y_size_bits(k)) as f64,
        num_buckets(k),
        security_bits,
    )
}

/// Smallest number that none of `num_buckets` binomially distributed numbers exceeds with
/// probability of at least `1 - 2^-security_bits`, when each of `num_elements` elements
/// independently lands in any particular bucket with `bucket_probability`.
///
/// Past the mean, each probability is smaller than the previous one by at least the ratio of the
/// first two, so the tail is bounded by a geometric series, and the union bound covers all buckets.
/// Unlike approximations like the Chernoff bound, this is exact up to floating point rounding.
pub(super) const fn binomial_upper_bound(
    num_elements: usize,
    bucket_probability: f64,
    num_buckets: usize,
    security_bits: u8,
) -> usize {
    let odds = bucket_probability / (1.0 - bucket_probability);

    let mut max_tail_probability = 1.0 / num_buckets as f64;
    let mut bit = 0;
    while bit < security_bits {
        max_tail_probability /= 2.0;
        bit += 1;
    }

    // Probability of an empty bucket, `(1 - bucket_probability)^num_elements`
    let mut probability = 1.0;
    {
        let mut base = 1.0 - bucket_probability;
        let mut exponent = num_elements;
        while exponent > 0 {
            if exponent % 2 == 1 {
                probability *= base;
            }
            base *= base;
            exponent /= 2;
        }
    }

    let mut bucket_size = 0;
    loop {
        // Probability of exactly `bucket_size + 1` elements
        let next_probability =
            probability * (num_elements - bucket_size) as f64 / (bucket_size + 1) as f64 * odds;
        // Ratio between probabilities of `bucket_size + 2` and `bucket_size + 1` elements, all the
        // following ratios are smaller
        let ratio = (num_elements - bucket_size - 1) as f64 / (bucket_size + 2) as f64 * odds;
        if ratio < 1.0 && next_probability / (1.0 - ratio) <= max_tail_probability {
            return bucket_size;
        }

        probability = next_probability;
        bucket_size += 1;
    }
}

const {
    assert!(MAX_BUCKET_SIZE >= bucket_size_upper_bound(K, BUCKET_SIZE_UPPER_BOUND_SECURITY_BITS));
    // Must be an odd multiple of 256 bytes, see description of the constant
    assert!((MAX_BUCKET_SIZE * size_of::<PositionR>()) % 512 == 256);
}
