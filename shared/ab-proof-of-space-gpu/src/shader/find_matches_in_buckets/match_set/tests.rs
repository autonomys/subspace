use crate::shader::constants::{PARAM_M, REDUCED_BUCKET_SIZE};
use crate::shader::find_matches_in_buckets::match_set::MatchSet;
use chacha20::ChaCha8Rng;
use rand::prelude::*;

/// `num_matches` returns the number of matches for each pair, `0` means it is not inserted
fn test_match_set<NumMatches>(mut num_matches: NumMatches)
where
    NumMatches: FnMut() -> u32,
{
    let mut match_set = MatchSet::new();
    let pairs = (0..REDUCED_BUCKET_SIZE)
        .flat_map(|bucket_offset| (0..u32::from(PARAM_M)).map(move |m| (bucket_offset, m)))
        .map(|(bucket_offset, m)| (bucket_offset, m, num_matches()))
        .collect::<Vec<_>>();

    // The order in which pairs are inserted must not matter
    for &(bucket_offset, m, num_matches) in pairs.iter().rev() {
        if num_matches > 0 {
            match_set.insert_data_parallel(bucket_offset, m, num_matches);
        }
    }

    let mut num_matches_before = 0;
    for pairs in pairs.as_chunks::<{ PARAM_M as usize }>().0 {
        let bucket_offset = pairs[0].0;
        assert_eq!(
            match_set.num_matches_before(bucket_offset),
            num_matches_before,
            "bucket_offset={bucket_offset}"
        );

        let (low, high) = match_set.ms(bucket_offset);
        for &(_, m, num_matches) in pairs {
            let is_inserted = (((u64::from(high) << u32::BITS) | u64::from(low)) >> m) & 1 == 1;
            assert_eq!(
                is_inserted,
                num_matches > 0,
                "bucket_offset={bucket_offset}, m={m}"
            );
            num_matches_before += num_matches;
        }
    }
    assert_eq!(match_set.num_matches(), num_matches_before);
}

#[test]
fn match_set_random() {
    let mut rng = ChaCha8Rng::from_seed(Default::default());

    test_match_set(|| {
        if rng.random_ratio(1, u32::from(PARAM_M)) {
            rng.random_range(1..=2)
        } else {
            0
        }
    });
}

#[test]
fn match_set_empty() {
    test_match_set(|| 0);
}

#[test]
fn match_set_full() {
    test_match_set(|| 2);
}
