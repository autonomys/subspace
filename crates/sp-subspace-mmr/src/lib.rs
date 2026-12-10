//! Primitives for Subspace MMR.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(all(feature = "std", feature = "runtime-benchmarks"))]
pub mod benchmarking;
#[cfg(feature = "std")]
pub mod host_functions;
mod runtime_interface;

#[cfg(feature = "std")]
pub use runtime_interface::domain_mmr_runtime_interface::HostFunctions as DomainHostFunctions;
#[cfg(feature = "std")]
pub use runtime_interface::subspace_mmr_runtime_interface::HostFunctions;
pub use runtime_interface::{domain_mmr_runtime_interface, subspace_mmr_runtime_interface};

#[cfg(not(feature = "std"))]
extern crate alloc;

use parity_scale_codec::{Decode, Encode};
use scale_info::TypeInfo;
use sp_core::DecodeWithMemTracking;
use sp_mmr_primitives::{EncodableOpaqueLeaf, LeafProof as MmrProof};
use sp_runtime::traits::{UniqueSaturatedInto, Zero};

/// MMR leaf structure
#[derive(Debug, Decode, Encode, TypeInfo, PartialEq, Eq, Clone)]
pub enum MmrLeaf<BlockNumber, Hash> {
    /// V0 version of leaf data
    V0(LeafDataV0<BlockNumber, Hash>),
}

impl<BlockNumber: Clone, Hash: Clone> MmrLeaf<BlockNumber, Hash> {
    pub fn state_root(&self) -> Hash {
        match self {
            MmrLeaf::V0(leaf) => leaf.state_root.clone(),
        }
    }

    pub fn block_number(&self) -> BlockNumber {
        match self {
            MmrLeaf::V0(leaf) => leaf.block_number.clone(),
        }
    }
}

/// MMR v0 leaf data
#[derive(Debug, Decode, Encode, TypeInfo, PartialEq, Eq, Clone)]
pub struct LeafDataV0<BlockNumber, Hash> {
    pub block_number: BlockNumber,
    pub block_hash: Hash,
    /// Can be used to prove specific storage after block was pruned
    pub state_root: Hash,
    /// Can be used to prove block body
    pub extrinsics_root: Hash,
}

/// Consensus chain MMR leaf and its Proof at specific block.
///
/// The verifier is not required to contains any the MMR offchain data but this proof
/// will be expired after `N` blocks where `N` is the number of MMR root stored in the
// consensus chain runtime.
#[derive(Debug, Clone, Encode, Decode, Eq, PartialEq, TypeInfo, DecodeWithMemTracking)]
pub struct ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash> {
    /// Consensus block the proof was generated at.
    ///
    /// Must be bound to the proof's leaf count: the consensus chain stores the MMR root the proof
    /// is verified against under this block number, so `consensus_block_number` must equal
    /// `proof.leaf_count`. Use [`Self::has_bound_consensus_block_number`] to check it.
    pub consensus_block_number: CBlockNumber,
    pub consensus_block_hash: CBlockHash,
    /// Encoded MMR leaf
    pub opaque_mmr_leaf: EncodableOpaqueLeaf,
    /// MMR proof for the leaf above.
    pub proof: MmrProof<MmrHash>,
}

impl<CBlockNumber, CBlockHash, MmrHash>
    ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>
where
    CBlockNumber: Copy + UniqueSaturatedInto<u64> + Zero,
{
    /// Returns whether the claimed `consensus_block_number` is bound to the MMR proof.
    ///
    /// The consensus chain stores the MMR root of a given number of leaves under the consensus
    /// block number of the same value, so a proof generated against that root must claim
    /// `consensus_block_number == proof.leaf_count`.
    pub fn has_bound_consensus_block_number(&self) -> bool {
        !self.consensus_block_number.is_zero()
            && self.consensus_block_number.unique_saturated_into() == self.proof.leaf_count
    }
}

/// Trait to verify MMR proofs
pub trait MmrProofVerifier<MmrHash, CBlockNumber: Decode, CBlockHash: Decode> {
    /// Verifies the MMR proof and extracts the leaf.
    ///
    /// Only called with a proof whose claimed consensus block number is bound to its leaf count;
    /// [`Self::verify_proof_and_extract_leaf`] enforces that before delegating here.
    fn verify_bound_proof_and_extract_leaf(
        mmr_leaf_proof: ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>,
    ) -> Option<MmrLeaf<CBlockNumber, CBlockHash>>;

    /// Verifies the MMR proof and extracts the leaf, rejecting a proof whose claimed consensus
    /// block number is not bound to its leaf count.
    ///
    /// This is the entry point verifiers use through this trait. The binding is part of the
    /// verification rather than something every implementor has to remember.
    fn verify_proof_and_extract_leaf(
        mmr_leaf_proof: ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>,
    ) -> Option<MmrLeaf<CBlockNumber, CBlockHash>>
    where
        CBlockNumber: Copy + UniqueSaturatedInto<u64> + Zero,
    {
        if !mmr_leaf_proof.has_bound_consensus_block_number() {
            return None;
        }
        Self::verify_bound_proof_and_extract_leaf(mmr_leaf_proof)
    }

    fn verify_proof_stateless(
        _mmr_root: MmrHash,
        _mmr_leaf_proof: ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>,
    ) -> Option<MmrLeaf<CBlockNumber, CBlockHash>> {
        None
    }

    fn extract_leaf_without_verifying(
        mmr_leaf_proof: ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>,
    ) -> Option<MmrLeaf<CBlockNumber, CBlockHash>> {
        mmr_leaf_proof
            .opaque_mmr_leaf
            .into_opaque_leaf()
            .try_decode()
    }
}

impl<MmrHash, CBlockNumber: Decode, CBlockHash: Decode>
    MmrProofVerifier<MmrHash, CBlockNumber, CBlockHash> for ()
{
    fn verify_bound_proof_and_extract_leaf(
        _mmr_leaf_proof: ConsensusChainMmrLeafProof<CBlockNumber, CBlockHash, MmrHash>,
    ) -> Option<MmrLeaf<CBlockNumber, CBlockHash>> {
        None
    }
}
