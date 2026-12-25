use crate::shader::constants::{K, NUM_CHUNKS, NUM_MATCH_BUCKETS, REDUCED_MATCHES_COUNT};
use crate::shader::find_proofs::PROOF_BYTES;
use crate::shader::types::{Position, X};

pub(super) fn find_proofs_correct(
    table_2_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_3_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_4_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_5_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_6_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    proof_targets: &[[Position; 2]; NUM_CHUNKS],
) -> Vec<[u8; PROOF_BYTES]> {
    proof_targets
        .iter()
        .map(|&table_6_proof_targets| {
            find_proof_raw_internal(
                table_2_positions,
                table_3_positions,
                table_4_positions,
                table_5_positions,
                table_6_positions,
                table_6_proof_targets,
            )
        })
        .collect()
}

fn find_proof_raw_internal(
    table_2_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_3_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_4_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_5_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_6_positions: &[[[Position; 2]; REDUCED_MATCHES_COUNT]; NUM_MATCH_BUCKETS],
    table_6_proof_targets: [Position; 2],
) -> [u8; PROOF_BYTES] {
    let mut proof = [0u8; PROOF_BYTES];

    // TODO: Optimize with SIMD
    table_6_proof_targets
        .into_iter()
        .flat_map(|position| table_6_positions.as_flattened()[position as usize])
        .flat_map(|position| table_5_positions.as_flattened()[position as usize])
        .flat_map(|position| table_4_positions.as_flattened()[position as usize])
        .flat_map(|position| table_3_positions.as_flattened()[position as usize])
        .flat_map(|position| table_2_positions.as_flattened()[position as usize])
        .map(|position| {
            // X matches position
            X::from(position)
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
                << (u32::BITS as usize - (usize::from(K) + x_offset_in_bits % u8::BITS as usize));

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
