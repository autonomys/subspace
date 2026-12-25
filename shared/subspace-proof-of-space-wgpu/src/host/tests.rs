use crate::host::encode_record;
use std::iter;
use subspace_core_primitives::ScalarBytes;
use subspace_core_primitives::pieces::Record;
use subspace_core_primitives::pos::PosProof;

type Chunk = [u8; ScalarBytes::FULL_BYTES];

fn chunk(domain: u8, index: usize) -> Chunk {
    let mut chunk = [domain; ScalarBytes::FULL_BYTES];
    chunk[..size_of::<u32>()].copy_from_slice(&(index as u32).to_le_bytes());
    chunk
}

fn proof(s_bucket: usize) -> PosProof {
    let mut proof = [3; PosProof::SIZE];
    proof[..size_of::<u32>()].copy_from_slice(&(s_bucket as u32).to_le_bytes());
    PosProof::from(proof)
}

/// Encode a record with proofs only in `s_buckets_with_proofs` and compare with a straightforward
/// implementation
fn check_encode_record(s_buckets_with_proofs: &[usize]) {
    let source_chunks = (0..Record::NUM_CHUNKS)
        .map(|index| chunk(1, index))
        .collect::<Vec<_>>();
    let parity_chunks = (0..Record::NUM_CHUNKS)
        .map(|index| chunk(2, index))
        .collect::<Vec<_>>();
    let s_bucket_chunks = iter::zip(&source_chunks, &parity_chunks)
        .flat_map(|(source, parity)| [*source, *parity])
        .collect::<Vec<_>>();

    let mut found_proofs = [0u8; Record::NUM_S_BUCKETS / u8::BITS as usize];
    for s_bucket in s_buckets_with_proofs {
        found_proofs[s_bucket / u8::BITS as usize] |= 1 << (s_bucket % u8::BITS as usize);
    }
    // Contents of proofs that were not found is arbitrary and must not be used
    let mut proofs = vec![PosProof::from([0xff; PosProof::SIZE]); Record::NUM_CHUNKS];
    for (output, &s_bucket) in proofs.iter_mut().zip(s_buckets_with_proofs) {
        *output = proof(s_bucket);
    }

    let mut record = Record::new_boxed();
    record.copy_from_slice(&source_chunks);
    let encoded_chunks_used = encode_record(
        &mut record,
        &parity_chunks,
        &found_proofs,
        proofs.as_slice().try_into().unwrap(),
    );

    let used_s_buckets =
        &s_buckets_with_proofs[..s_buckets_with_proofs.len().min(Record::NUM_CHUNKS)];
    let mut expected_chunks_used = vec![false; Record::NUM_S_BUCKETS];
    for &s_bucket in used_s_buckets {
        expected_chunks_used[s_bucket] = true;
    }
    let encoded_chunks = used_s_buckets.iter().map(|&s_bucket| {
        let hash = proof(s_bucket).hash();
        let mut chunk = s_bucket_chunks[s_bucket];
        for (byte, hash_byte) in chunk.iter_mut().zip(hash.iter()) {
            *byte ^= hash_byte;
        }
        chunk
    });
    let unencoded_chunks = iter::zip(&s_bucket_chunks, &expected_chunks_used)
        .filter_map(|(chunk, used)| (!used).then_some(*chunk));
    let expected_record = encoded_chunks
        .chain(unencoded_chunks)
        .take(Record::NUM_CHUNKS)
        .collect::<Vec<_>>();

    assert!(encoded_chunks_used == expected_chunks_used);
    assert!(record.as_slice() == expected_record);
}

#[test]
fn encode_record_with_too_few_proofs() {
    check_encode_record(&[]);
    // Leaves gaps both between s-buckets with proofs and at the end
    let s_buckets = (0..Record::NUM_S_BUCKETS)
        .filter(|s_bucket| s_bucket % 7 < 3)
        .collect::<Vec<_>>();
    assert!(s_buckets.len() < Record::NUM_CHUNKS);
    check_encode_record(&s_buckets);

    let s_buckets = (1..Record::NUM_S_BUCKETS)
        .step_by(2)
        .skip(1)
        .collect::<Vec<_>>();
    assert_eq!(s_buckets.len(), Record::NUM_CHUNKS - 1);
    check_encode_record(&s_buckets);
}

#[test]
fn encode_record_with_enough_proofs() {
    let s_buckets = (0..Record::NUM_S_BUCKETS).step_by(2).collect::<Vec<_>>();
    assert_eq!(s_buckets.len(), Record::NUM_CHUNKS);
    check_encode_record(&s_buckets);

    let s_buckets = (0..Record::NUM_S_BUCKETS)
        .filter(|s_bucket| s_bucket % 5 != 1)
        .collect::<Vec<_>>();
    assert!(s_buckets.len() > Record::NUM_CHUNKS);
    check_encode_record(&s_buckets);
}
