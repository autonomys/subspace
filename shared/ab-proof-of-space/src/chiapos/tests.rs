#![cfg(not(miri))]

use crate::chiapos::table::types::{Metadata, Position, X};
use crate::chiapos::table::{compute_f1, compute_fn};
use crate::chiapos::{PROOF_SIZE, Proofs, Table, Tables};
use alloc::boxed::Box;
use alloc::vec::Vec;
#[cfg(feature = "parallel")]
use core::mem::MaybeUninit;
use subspace_core_primitives::pieces::Record;
use subspace_core_primitives::sectors::SBucket;

const K: u8 = 17;

#[test]
fn self_verification() {
    let seed = [1; 32];
    let tables = Tables::<K>::create(seed);
    #[cfg(feature = "parallel")]
    let tables_parallel = Tables::<K>::create_parallel(seed);

    let all_proofs = Tables::<K>::create_proofs(seed);
    #[cfg(feature = "parallel")]
    let all_proofs_parallel = Tables::<K>::create_proofs_parallel(seed);

    for challenge_index in 0..1000_u32 {
        let mut challenge = [0; 32];
        challenge[..size_of::<u32>()].copy_from_slice(&challenge_index.to_le_bytes());
        let first_challenge_bytes = challenge[..4].try_into().unwrap();
        let qualities = tables.find_quality(&challenge).collect::<Vec<_>>();
        #[cfg(feature = "parallel")]
        assert_eq!(
            qualities,
            tables_parallel.find_quality(&challenge).collect::<Vec<_>>(),
            "challenge index {challenge_index}"
        );
        let proofs = tables.find_proof(first_challenge_bytes).collect::<Vec<_>>();
        #[cfg(feature = "parallel")]
        assert_eq!(
            proofs,
            tables_parallel
                .find_proof(first_challenge_bytes)
                .collect::<Vec<_>>(),
            "challenge index {challenge_index}"
        );

        assert_eq!(qualities.len(), proofs.len());

        for (quality, proof) in qualities.into_iter().zip(&proofs) {
            assert_eq!(
                Some(quality),
                Tables::<K>::verify(&seed, &challenge, proof),
                "challenge index {challenge_index}"
            );
            let mut bad_challenge = [0; 32];
            bad_challenge[..size_of::<u32>()].copy_from_slice(&(challenge_index + 1).to_le_bytes());
            assert!(
                Tables::<K>::verify(&seed, &bad_challenge, proof).is_none(),
                "challenge index {challenge_index}"
            );
        }

        {
            // Under Subspace's little-endian convention the proof binned at s-bucket `cs` is the
            // one the search finds for challenge `cs`, using the same `to_le_bytes` seam the
            // consensus verifier applies.
            let s_bucket = SBucket::from(challenge_index as u16);
            assert_eq!(
                proofs.first().copied(),
                all_proofs.for_s_bucket(s_bucket),
                "challenge index {challenge_index}"
            );
            #[cfg(feature = "parallel")]
            assert_eq!(
                proofs.first().copied(),
                all_proofs_parallel.for_s_bucket(s_bucket),
                "challenge index {challenge_index}"
            );
        }
    }
}

/// When fewer s-buckets have a target in the last table than there must be proofs, the first
/// s-buckets without a target get a placeholder proof, which both the sequential and the parallel
/// implementations must do the same way
#[test]
fn placeholder_proofs_fill_missing_proofs() {
    let seed = [1; 32];

    let table_1 = Table::<K, 1>::create(seed);
    let (table_2, _) = Table::<K, 2>::create(table_1);
    let (table_3, table_2) = Table::<K, 3>::create(table_2);
    let (table_4, table_3) = Table::<K, 4>::create(table_3);
    let (table_5, table_4) = Table::<K, 5>::create(table_4);
    let (table_6, table_5) = Table::<K, 6>::create(table_5);
    let (mut table_6_proof_targets, table_6) = Table::<K, 7>::create_proof_targets(table_6);

    // Remove most targets, such that there are not enough of them left
    for (s_bucket, table_6_proof_targets) in table_6_proof_targets.iter_mut().enumerate() {
        if s_bucket % 4 != 0 {
            *table_6_proof_targets = [Position::ZERO; 2];
        }
    }
    let num_targets = table_6_proof_targets
        .iter()
        .filter(|&table_6_proof_targets| table_6_proof_targets != &[Position::ZERO; 2])
        .count();
    assert!(num_targets < Record::NUM_CHUNKS);

    let mut proofs = Box::<Proofs<K>>::new_uninit();
    Tables::<K>::find_proofs_internal(
        &table_2,
        &table_3,
        &table_4,
        &table_5,
        &table_6,
        &table_6_proof_targets,
        &mut proofs,
    );
    // SAFETY: Initialized by the function above
    let proofs = unsafe { proofs.assume_init() };

    // The parallel implementation only differs in how it collects targets for proofs, which must
    // match proofs of the sequential implementation, including placeholders
    #[cfg(feature = "parallel")]
    {
        let mut found_proofs = [0; _];
        let mut targets = Box::new([MaybeUninit::uninit(); _]);
        let targets = Tables::<K>::collect_proof_targets(
            &table_6_proof_targets,
            &mut found_proofs,
            &mut targets,
        );
        assert!(found_proofs == proofs.found_proofs, "Found proofs differ");
        for (target, proof) in targets.iter().zip(&proofs.proofs) {
            assert_eq!(
                target == &[Position::ZERO; 2],
                proof == &Proofs::<K>::PLACEHOLDER_PROOF
            );
        }
    }

    let mut num_placeholders = Record::NUM_CHUNKS - num_targets;
    for (s_bucket, table_6_proof_targets) in table_6_proof_targets.iter().enumerate() {
        let proof = proofs.for_s_bucket(SBucket::from(s_bucket as u16));

        if table_6_proof_targets != &[Position::ZERO; 2] {
            let proof = proof.unwrap();
            assert_ne!(proof, Proofs::<K>::PLACEHOLDER_PROOF, "s-bucket {s_bucket}");
            if s_bucket % 64 == 0 {
                // Subspace's little-endian s-bucket convention, the same as the consensus verifier
                let first_k_challenge_bits = u32::from_be_bytes((s_bucket as u32).to_le_bytes())
                    >> (u32::BITS - u32::from(K));
                assert!(
                    Tables::<K>::verify_only_raw(&seed, first_k_challenge_bits, &proof),
                    "s-bucket {s_bucket}"
                );
            }
        } else if num_placeholders > 0 {
            num_placeholders -= 1;
            assert_eq!(
                proof,
                Some(Proofs::<K>::PLACEHOLDER_PROOF),
                "s-bucket {s_bucket}"
            );
        } else {
            assert_eq!(proof, None, "s-bucket {s_bucket}");
        }
    }
    assert_eq!(num_placeholders, 0);
}

/// A proof made of the same `x` repeated has identical `y`s on both sides of every match. Such
/// `y`s are in the same bucket rather than adjacent ones, so these proofs must never be accepted,
/// even for the challenge that their last `y` corresponds to.
#[test]
fn constant_proofs_are_rejected() {
    let seed = [1; 32];

    for x in 0..4096_u32 {
        let metadata = Metadata::from(X::from(x));
        let y = compute_f1::<K>(X::from(x), &seed);
        let (y, metadata) = compute_fn::<K, 2, 1>(y, metadata, metadata);
        let (y, metadata) = compute_fn::<K, 3, 2>(y, metadata, metadata);
        let (y, metadata) = compute_fn::<K, 4, 3>(y, metadata, metadata);
        let (y, metadata) = compute_fn::<K, 5, 4>(y, metadata, metadata);
        let (y, metadata) = compute_fn::<K, 6, 5>(y, metadata, metadata);
        let (y, _metadata) = compute_fn::<K, 7, 6>(y, metadata, metadata);

        let mut proof = [0_u8; PROOF_SIZE::<K>];
        for offset_in_bits in 0..usize::from(K) * 64 {
            let bit_index = usize::from(K) - 1 - offset_in_bits % usize::from(K);
            if (x >> bit_index) & 1 == 1 {
                proof[offset_in_bits / u8::BITS as usize] |=
                    0b1000_0000 >> (offset_in_bits % u8::BITS as usize);
            }
        }

        assert!(
            !Tables::<K>::verify_only_raw(&seed, y.first_k_bits(), &proof),
            "x {x}"
        );
    }
}
