//! Chia proof of space backed by abundance's `ab-proof-of-space`.
//!
//! Proofs are looked up under Subspace's s-bucket convention, so they verify under the existing
//! [`ChiaTable`] verifier.

use crate::chia::ChiaTable;
use crate::{PosTableType, Table, TableGenerator};
use ab_proof_of_space::chiapos::{Proofs, Tables};
use alloc::boxed::Box;
use core::fmt;
use subspace_core_primitives::pos::{PosProof, PosSeed};
use subspace_core_primitives::sectors::SBucket;
use subspace_core_primitives::solutions::SolutionPotVerifier;

const K: u8 = PosProof::K;

/// Proof of space table generator.
///
/// Chia implementation.
#[derive(Debug, Default, Clone)]
pub struct ChiaV2TableGenerator;

impl TableGenerator<ChiaV2Table> for ChiaV2TableGenerator {
    fn generate(&self, seed: &PosSeed) -> ChiaV2Table {
        ChiaV2Table {
            proofs: Tables::<K>::create_proofs((*seed).into()),
        }
    }

    #[cfg(feature = "parallel")]
    fn generate_parallel(&self, seed: &PosSeed) -> ChiaV2Table {
        ChiaV2Table {
            proofs: Tables::<K>::create_proofs_parallel((*seed).into()),
        }
    }
}

/// Proof of space table.
///
/// Chia implementation.
pub struct ChiaV2Table {
    proofs: Box<Proofs<K>>,
}

impl fmt::Debug for ChiaV2Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChiaV2Table").finish_non_exhaustive()
    }
}

impl SolutionPotVerifier for ChiaV2Table {
    fn is_proof_valid(seed: &PosSeed, challenge_index: u32, proof: &PosProof) -> bool {
        <ChiaTable as SolutionPotVerifier>::is_proof_valid(seed, challenge_index, proof)
    }
}

impl Table for ChiaV2Table {
    const TABLE_TYPE: PosTableType = PosTableType::Chia;
    type Generator = ChiaV2TableGenerator;

    fn find_proof(&self, challenge_index: u32) -> Option<PosProof> {
        self.proofs
            .for_s_bucket(SBucket::from(challenge_index as u16))
            // A placeholder is used when there are not enough proofs, but it is not a valid proof,
            // such s-buckets are treated as not having a proof, which is how the GPU plotter
            // treats them too
            .filter(|proof| *proof != Proofs::<K>::PLACEHOLDER_PROOF)
            .map(PosProof::from)
    }

    fn is_proof_valid(seed: &PosSeed, challenge_index: u32, proof: &PosProof) -> bool {
        <Self as SolutionPotVerifier>::is_proof_valid(seed, challenge_index, proof)
    }
}

#[cfg(test)]
mod tests;
