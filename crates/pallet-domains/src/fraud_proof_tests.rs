//! Tests for XDM fraud proof verification and cross-domain execution receipt handling.

use crate::block_tree::BlockTreeNode;
use crate::domain_registry::DomainConfigParams;
use crate::mock::{Balance, Block, DOMAIN_ID, Domains, Test};
use crate::pallet::{
    BlockTree, BlockTreeNodes, HeadReceiptNumber, LatestConfirmedDomainExecutionReceipt,
    NextDomainId, PendingSlashes,
};
use crate::staking_epoch::do_finalize_domain_current_epoch;
use crate::tests::{
    create_dummy_bundle_with_receipts, extend_block_tree_from_zero, get_block_tree_node_at,
    new_test_ext_with_extensions,
};
use crate::{Config, DomainHashingFor, FraudProofError, OperatorConfig, RawOrigin as DomainOrigin};
use domain_runtime_primitives::opaque::Header as DomainHeader;
use frame_support::assert_ok;
use frame_support::traits::Currency;
use frame_system::RawOrigin as SystemOrigin;
use parity_scale_codec::{Compact, Encode};
use sp_core::{H256, Pair};
use sp_domains::bundle::{InboxedBundle, InvalidBundleType};
use sp_domains::execution_receipt::ExecutionReceipt;
use sp_domains::execution_receipt::execution_receipt_v0::ExecutionReceiptV0;
use sp_domains::merkle_tree::MerkleTree;
use sp_domains::storage::RawGenesis;
use sp_domains::{
    DomainId, OperatorAllowList, OperatorId, OperatorPair, PermissionedActionAllowedBy, RuntimeType,
};
use sp_domains_fraud_proof::fraud_proof::{
    FraudProof, FraudProofVariant, InvalidBundlesProof, InvalidBundlesProofData,
    InvalidDomainBlockHashProof, MmrRootProof, VerificationError,
};
use sp_domains_fraud_proof::storage_proof::{
    FraudProofStorageKeyProvider, FraudProofStorageKeyRequest, MmrRootStorageProof,
};
use sp_domains_fraud_proof::verification::verify_invalid_bundles_fraud_proof;
use sp_domains_fraud_proof::{
    DomainInherentExtrinsic, DomainInherentExtrinsicData, DomainStorageKeyRequest,
    FraudProofExtension, FraudProofHostFunctions, StatelessDomainRuntimeCall,
};
use sp_mmr_primitives::mmr_lib::util::{MemMMR, MemStore};
use sp_mmr_primitives::mmr_lib::{self, MMR, Merge, MerkleProof, leaf_index_to_pos};
use sp_mmr_primitives::{EncodableOpaqueLeaf, LeafProof};
use sp_runtime::OpaqueExtrinsic;
use sp_runtime::traits::{BlakeTwo256, Hash as HashT};
use sp_subspace_mmr::{ConsensusChainMmrLeafProof, LeafDataV0, MmrLeaf, MmrProofVerifier};
use sp_trie::{LayoutV1, MemoryDB, StorageProof, TrieDBMutBuilder, TrieMut};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use subspace_runtime_primitives::AI3;

/// MMR node used by the pallet: leaf data hashed as `H(SCALE(leaf))`, inner nodes as
/// `H(left_hash || right_hash)`.
#[derive(Clone, PartialEq, Eq, Debug)]
enum TestNode {
    Data(Vec<u8>),
    Hash(H256),
}

impl TestNode {
    fn hash(&self) -> H256 {
        match self {
            TestNode::Data(bytes) => BlakeTwo256::hash(bytes),
            TestNode::Hash(hash) => *hash,
        }
    }
}

struct TestMerge;

impl Merge for TestMerge {
    type Item = TestNode;

    fn merge(left: &Self::Item, right: &Self::Item) -> mmr_lib::Result<Self::Item> {
        let mut concat = left.hash().as_bytes().to_vec();
        concat.extend_from_slice(right.hash().as_bytes());
        Ok(TestNode::Hash(BlakeTwo256::hash(&concat)))
    }
}

type TestMmr<'a> = MemMMR<'a, TestNode, TestMerge>;

fn build_mmr<'a>(store: &'a MemStore<TestNode>, leaf_encodings: &[Vec<u8>]) -> TestMmr<'a> {
    let mut mmr = MMR::new(0, store);
    for leaf in leaf_encodings {
        mmr.push(TestNode::Data(leaf.clone())).unwrap();
    }
    mmr
}

fn mmr_root(mmr: &TestMmr<'_>) -> H256 {
    mmr.get_root().unwrap().hash()
}

fn mmr_leaf_proof(
    mmr: &TestMmr<'_>,
    leaf_count: u64,
    leaf_index: u64,
    opaque_leaf: EncodableOpaqueLeaf,
    consensus_block_number: u32,
) -> ConsensusChainMmrLeafProof<u32, H256, H256> {
    let proof = mmr.gen_proof(vec![leaf_index_to_pos(leaf_index)]).unwrap();
    ConsensusChainMmrLeafProof {
        consensus_block_number,
        consensus_block_hash: H256::random(),
        opaque_mmr_leaf: opaque_leaf,
        proof: LeafProof {
            leaf_indices: vec![leaf_index],
            leaf_count,
            items: proof.proof_items().iter().map(|node| node.hash()).collect(),
        },
    }
}

thread_local! {
    /// MMR root the consensus runtime would look up for a given consensus block number.
    static MMR_ROOTS: RefCell<BTreeMap<u32, H256>> = const { RefCell::new(BTreeMap::new()) };
}

/// Mirrors `crates/subspace-runtime/src/lib.rs`'s `MmrProofVerifier`.
struct TestMmrProofVerifier;

impl MmrProofVerifier<H256, u32, H256> for TestMmrProofVerifier {
    fn verify_bound_proof_and_extract_leaf(
        mmr_leaf_proof: ConsensusChainMmrLeafProof<u32, H256, H256>,
    ) -> Option<MmrLeaf<u32, H256>> {
        let root = MMR_ROOTS.with(|roots| {
            roots
                .borrow()
                .get(&mmr_leaf_proof.consensus_block_number)
                .copied()
        })?;
        Self::verify_proof_stateless(root, mmr_leaf_proof)
    }

    fn verify_proof_stateless(
        mmr_root: H256,
        mmr_leaf_proof: ConsensusChainMmrLeafProof<u32, H256, H256>,
    ) -> Option<MmrLeaf<u32, H256>> {
        let ConsensusChainMmrLeafProof {
            opaque_mmr_leaf,
            proof,
            ..
        } = mmr_leaf_proof;
        // Hash the re-encoded leaf, like the consensus runtime.
        let leaf: MmrLeaf<u32, H256> = opaque_mmr_leaf.into_opaque_leaf().try_decode()?;
        let canonical_leaf = EncodableOpaqueLeaf::from_leaf(&leaf);
        let leaf_index = *proof.leaf_indices.first()?;
        let leaf_count = proof.leaf_count;
        // `NodesUtils::size()`: number of MMR nodes for `leaf_count` leaves.
        let mmr_size = 2 * leaf_count - leaf_count.count_ones() as u64;
        let merkle_proof = MerkleProof::<TestNode, TestMerge>::new(
            mmr_size,
            proof
                .items
                .iter()
                .map(|hash| TestNode::Hash(*hash))
                .collect(),
        );
        let leaves = vec![(
            leaf_index_to_pos(leaf_index),
            TestNode::Data(canonical_leaf.0),
        )];
        if !merkle_proof.verify(TestNode::Hash(mmr_root), leaves).ok()? {
            return None;
        }
        Some(leaf)
    }
}

fn trie_with_key(key: Vec<u8>, value: Vec<u8>) -> (H256, StorageProof) {
    use sp_state_machine::{TrieBackendBuilder, prove_read};
    let mut db = MemoryDB::<BlakeTwo256>::default();
    let mut root = H256::default();
    {
        let mut trie = TrieDBMutBuilder::<LayoutV1<BlakeTwo256>>::new(&mut db, &mut root).build();
        trie.insert(&key, &value).unwrap();
    }
    let backend = TrieBackendBuilder::<_, BlakeTwo256>::new(db, root).build();
    let proof = prove_read(backend, &[key]).expect("prove_read must succeed");
    (root, proof)
}

fn mmr_root_storage_key(block_number: u32) -> Vec<u8> {
    let mut key = b"fraud-proof-test:MmrRootHashes:".to_vec();
    key.extend(block_number.encode());
    key
}

struct TestStorageKeyProvider;

impl FraudProofStorageKeyProvider<u32> for TestStorageKeyProvider {
    fn storage_key(req: FraudProofStorageKeyRequest<u32>) -> Vec<u8> {
        match req {
            FraudProofStorageKeyRequest::MmrRoot(block_number) => {
                mmr_root_storage_key(block_number)
            }
            _ => Vec::new(),
        }
    }
}

/// Stub host functions: returns the XDM MMR proof encoded in the bundle extrinsic proof.
struct StubFraudProofHostFunctions {
    xdm_mmr_proof: Vec<u8>,
}

impl FraudProofHostFunctions for StubFraudProofHostFunctions {
    fn derive_bundle_digest(
        &self,
        _domain_runtime_code: Vec<u8>,
        _bundle_body: Vec<OpaqueExtrinsic>,
    ) -> Option<H256> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn execution_proof_check(
        &self,
        _domain_block_id: (domain_runtime_primitives::BlockNumber, H256),
        _pre_state_root: H256,
        _encoded_proof: Vec<u8>,
        _execution_method: &str,
        _call_data: &[u8],
        _domain_runtime_code: Vec<u8>,
    ) -> Option<Vec<u8>> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn check_extrinsics_in_single_context(
        &self,
        _domain_runtime_code: Vec<u8>,
        _domain_block_id: (domain_runtime_primitives::BlockNumber, H256),
        _domain_block_state_root: H256,
        _bundle_extrinsics: Vec<OpaqueExtrinsic>,
        _encoded_proof: Vec<u8>,
    ) -> Option<Option<u32>> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn construct_domain_inherent_extrinsic(
        &self,
        _domain_runtime_code: Vec<u8>,
        _domain_inherent_extrinsic_data: DomainInherentExtrinsicData,
    ) -> Option<DomainInherentExtrinsic> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn domain_storage_key(
        &self,
        _domain_runtime_code: Vec<u8>,
        _req: DomainStorageKeyRequest,
    ) -> Option<Vec<u8>> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn domain_runtime_call(
        &self,
        _domain_runtime_code: Vec<u8>,
        _call: StatelessDomainRuntimeCall,
    ) -> Option<bool> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn bundle_weight(
        &self,
        _domain_runtime_code: Vec<u8>,
        _bundle_body: Vec<OpaqueExtrinsic>,
    ) -> Option<frame_support::weights::Weight> {
        unimplemented!("not used by the InvalidXDM verification path")
    }

    fn extract_xdm_mmr_proof(
        &self,
        _domain_runtime_code: Vec<u8>,
        _opaque_extrinsic: Vec<u8>,
    ) -> Option<Option<Vec<u8>>> {
        Some(Some(self.xdm_mmr_proof.clone()))
    }
}

/// A receipt with the given contents and a consistent execution trace root.
fn crafted_receipt(
    domain_block_number: u32,
    parent_domain_block_receipt_hash: H256,
    final_state_root: H256,
    inboxed_bundles: Vec<sp_domains::bundle::InboxedBundle<H256>>,
) -> ExecutionReceipt<u32, H256, u32, H256, Balance> {
    let execution_trace = vec![H256::random(), final_state_root];
    let trace: Vec<[u8; 32]> = execution_trace
        .iter()
        .map(|root| {
            root.encode()
                .try_into()
                .expect("H256 must fit into [u8; 32]")
        })
        .collect();
    let execution_trace_root = MerkleTree::from_leaves(trace.as_slice())
        .root()
        .expect("Compute merkle root of trace should success")
        .into();
    ExecutionReceipt::V0(ExecutionReceiptV0 {
        domain_block_number,
        domain_block_hash: H256::random(),
        domain_block_extrinsic_root: Default::default(),
        parent_domain_block_receipt_hash,
        consensus_block_number: domain_block_number,
        consensus_block_hash: H256::random(),
        inboxed_bundles,
        final_state_root,
        execution_trace,
        execution_trace_root,
        block_fees: Default::default(),
        transfers: Default::default(),
    })
}

/// Same as `tests::register_genesis_domain` but lets the caller pick a unique EVM chain id so
/// that two domains can be instantiated in one test.
fn register_genesis_domain_with_chain_id(
    creator: u128,
    operator_number: usize,
    domain_name: &str,
    evm_chain_id: u64,
) -> DomainId {
    let raw_genesis_storage = RawGenesis::dummy(vec![1, 2, 3, 4]).encode();
    assert_ok!(crate::Pallet::<Test>::set_permissioned_action_allowed_by(
        frame_support::dispatch::RawOrigin::Root.into(),
        PermissionedActionAllowedBy::Anyone,
    ));
    assert_ok!(crate::Pallet::<Test>::register_domain_runtime(
        frame_support::dispatch::RawOrigin::Root.into(),
        "evm".to_owned(),
        RuntimeType::Evm,
        raw_genesis_storage,
    ));

    let domain_id = NextDomainId::<Test>::get();
    <Test as Config>::Currency::make_free_balance_be(
        &creator,
        <Test as Config>::DomainInstantiationDeposit::get()
            + operator_number as u128 * <Test as Config>::MinOperatorStake::get()
            + <Test as pallet_balances::Config>::ExistentialDeposit::get(),
    );
    crate::Pallet::<Test>::instantiate_domain(
        frame_support::dispatch::RawOrigin::Signed(creator).into(),
        DomainConfigParams {
            domain_name: domain_name.to_owned(),
            runtime_id: 0,
            maybe_bundle_limit: None,
            bundle_slot_probability: (1, 1),
            operator_allow_list: OperatorAllowList::Anyone,
            initial_balances: Default::default(),
            domain_runtime_info: (evm_chain_id, Default::default()).into(),
        },
    )
    .unwrap();

    let pair = OperatorPair::from_seed(&[0; 32]);
    for _ in 0..operator_number {
        crate::Pallet::<Test>::register_operator(
            frame_support::dispatch::RawOrigin::Signed(creator).into(),
            domain_id,
            <Test as Config>::MinOperatorStake::get(),
            OperatorConfig {
                signing_key: pair.public(),
                minimum_nominator_stake: AI3,
                nomination_tax: Default::default(),
            },
        )
        .unwrap();
    }
    do_finalize_domain_current_epoch::<Test>(domain_id).unwrap();

    domain_id
}

/// The claimed `consensus_block_number` must equal the MMR proof's leaf count and must not be after the
/// bad receipt's consensus block, otherwise the XDM is invalid.
#[test]
fn invalid_xdm_fraud_proof_requires_bound_consensus_block_number() {
    // Consensus MMR with 16 leaves, leaf i describes consensus block i.
    const LEAF_COUNT: u64 = 16;
    const XDM_LEAF_INDEX: u64 = 10;
    const STATE_LEAF_INDEX: u64 = 5;

    let leaves: Vec<MmrLeaf<u32, H256>> = (0..LEAF_COUNT as u32)
        .map(|i| {
            MmrLeaf::V0(LeafDataV0 {
                block_number: i,
                block_hash: H256::from_low_u64_be(i as u64 + 1000),
                state_root: H256::from_low_u64_be(i as u64 + 2000),
                extrinsics_root: H256::default(),
            })
        })
        .collect();
    let leaf_encodings: Vec<Vec<u8>> = leaves.iter().map(Encode::encode).collect();
    let store = MemStore::<TestNode>::default();
    let mmr = build_mmr(&store, &leaf_encodings);
    let live_mmr_root = mmr_root(&mmr);

    let xdm_leaf = EncodableOpaqueLeaf::from_leaf(&leaves[XDM_LEAF_INDEX as usize]);
    // The honest proof was generated at block 16, the leaf count.
    let modified_xdm_leaf_proof =
        mmr_leaf_proof(&mmr, LEAF_COUNT, XDM_LEAF_INDEX, xdm_leaf.clone(), 4);
    let zero_xdm_leaf_proof = mmr_leaf_proof(&mmr, LEAF_COUNT, XDM_LEAF_INDEX, xdm_leaf, 0);
    let honest_xdm_leaf_proof = mmr_leaf_proof(
        &mmr,
        LEAF_COUNT,
        XDM_LEAF_INDEX,
        EncodableOpaqueLeaf::from_leaf(&leaves[XDM_LEAF_INDEX as usize]),
        LEAF_COUNT as u32,
    );

    // Point the claimed number at the live root, so only the leaf count check can reject the proof.
    MMR_ROOTS.with(|roots| {
        let mut roots = roots.borrow_mut();
        roots.insert(4, live_mmr_root);
        roots.insert(LEAF_COUNT as u32, live_mmr_root);
    });
    assert!(
        TestMmrProofVerifier::verify_proof_and_extract_leaf(modified_xdm_leaf_proof.clone())
            .is_none(),
        "a nonzero mismatched consensus block number must be rejected by the verifier"
    );
    assert!(
        TestMmrProofVerifier::verify_proof_and_extract_leaf(zero_xdm_leaf_proof.clone()).is_none(),
        "consensus block number zero must be rejected by the verifier"
    );
    let mut empty_mmr_leaf_proof = zero_xdm_leaf_proof.clone();
    empty_mmr_leaf_proof.proof.leaf_count = 0;
    assert!(
        !empty_mmr_leaf_proof.has_bound_consensus_block_number(),
        "consensus block number zero must be rejected even when it equals the leaf count"
    );
    assert!(
        TestMmrProofVerifier::verify_proof_and_extract_leaf(honest_xdm_leaf_proof.clone())
            .is_some(),
        "the honestly generated consensus block number must be accepted by the verifier"
    );

    // The XDM extrinsic is committed by the bundle's extrinsics root.
    let opaque_extrinsic =
        OpaqueExtrinsic::try_from_encoded_extrinsic(&b"relay_message".to_vec().encode()).unwrap();
    let (bundle_extrinsic_root, extrinsic_proof) =
        trie_with_key(Compact(0u32).encode(), opaque_extrinsic.encode());

    // Self-check: the generated proof must read the committed extrinsic back.
    {
        use sp_trie::read_trie_value;
        let db = extrinsic_proof.clone().into_memory_db::<BlakeTwo256>();
        let value = read_trie_value::<LayoutV1<BlakeTwo256>, _>(
            &db,
            &bundle_extrinsic_root,
            &Compact(0u32).encode(),
            None,
            None,
        )
        .expect("reading the trie proof must not error")
        .expect("the committed extrinsic must be present");
        assert_eq!(value, opaque_extrinsic.encode());
    }

    // The domain block was derived from a consensus block after the XDM proof was generated.
    let bad_receipt = crafted_receipt(
        LEAF_COUNT as u32 + 1,
        H256::random(),
        H256::random(),
        vec![InboxedBundle::valid(H256::random(), bundle_extrinsic_root)],
    );

    // A mismatched number proves the XDM invalid without an MMR root storage proof.
    let mut ext = new_test_ext_with_extensions();
    ext.register_extension(FraudProofExtension::new(Arc::new(
        StubFraudProofHostFunctions {
            xdm_mmr_proof: zero_xdm_leaf_proof.encode(),
        },
    )));
    ext.execute_with(|| {
        let invalid_bundles_proof = InvalidBundlesProof {
            bundle_index: 0,
            invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
            is_good_invalid_fraud_proof: true,
            proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                extrinsic_proof: extrinsic_proof.clone(),
                mmr_root_proof: None,
            },
        };

        assert!(
            verify_invalid_bundles_fraud_proof::<
                Block,
                DomainHeader,
                H256,
                Balance,
                TestStorageKeyProvider,
                TestMmrProofVerifier,
            >(
                bad_receipt.clone(),
                bad_receipt.clone(),
                &invalid_bundles_proof,
                DOMAIN_ID,
                H256::random(),
                Vec::new(),
            )
            .is_ok(),
            "a mismatched consensus block number must prove the XDM invalid without an MMR root storage proof"
        );
    });

    // The same applies to a nonzero mismatched number. The root stored under it is the one the XDM
    // proof verifies against, so only the number check can reject the XDM.
    let (early_state_root, early_storage_proof) =
        trie_with_key(mmr_root_storage_key(4), live_mmr_root.encode());
    let mut early_leaves: Vec<MmrLeaf<u32, H256>> = leaves.clone();
    early_leaves[STATE_LEAF_INDEX as usize] = MmrLeaf::V0(LeafDataV0 {
        block_number: STATE_LEAF_INDEX as u32,
        block_hash: H256::from_low_u64_be(STATE_LEAF_INDEX + 1000),
        state_root: early_state_root,
        extrinsics_root: H256::default(),
    });
    let early_leaf_encodings: Vec<Vec<u8>> = early_leaves.iter().map(Encode::encode).collect();
    let early_store = MemStore::<TestNode>::default();
    let early_mmr = build_mmr(&early_store, &early_leaf_encodings);
    let early_mmr_root = mmr_root(&early_mmr);
    MMR_ROOTS.with(|roots| roots.borrow_mut().insert(LEAF_COUNT as u32, early_mmr_root));
    let early_mmr_root_proof = MmrRootProof {
        mmr_proof: mmr_leaf_proof(
            &early_mmr,
            LEAF_COUNT,
            STATE_LEAF_INDEX,
            EncodableOpaqueLeaf::from_leaf(&early_leaves[STATE_LEAF_INDEX as usize]),
            LEAF_COUNT as u32,
        ),
        mmr_root_storage_proof: MmrRootStorageProof::from(early_storage_proof),
    };

    let mut ext = new_test_ext_with_extensions();
    ext.register_extension(FraudProofExtension::new(Arc::new(
        StubFraudProofHostFunctions {
            xdm_mmr_proof: modified_xdm_leaf_proof.encode(),
        },
    )));
    ext.execute_with(|| {
        let invalid_bundles_proof = InvalidBundlesProof {
            bundle_index: 0,
            invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
            is_good_invalid_fraud_proof: true,
            proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                extrinsic_proof: extrinsic_proof.clone(),
                mmr_root_proof: Some(early_mmr_root_proof),
            },
        };

        assert!(
            verify_invalid_bundles_fraud_proof::<
                Block,
                DomainHeader,
                H256,
                Balance,
                TestStorageKeyProvider,
                TestMmrProofVerifier,
            >(
                bad_receipt.clone(),
                bad_receipt.clone(),
                &invalid_bundles_proof,
                DOMAIN_ID,
                H256::random(),
                Vec::new(),
            )
            .is_ok(),
            "a nonzero mismatched consensus block number must be classified invalid"
        );
    });

    // A matching number: the XDM is valid, so a fraud proof claiming it is invalid is rejected.
    let (honest_state_root, honest_mmr_root_storage_proof) = trie_with_key(
        mmr_root_storage_key(LEAF_COUNT as u32),
        live_mmr_root.encode(),
    );
    let honest_leaves: Vec<MmrLeaf<u32, H256>> = (0..LEAF_COUNT as u32)
        .map(|i| {
            MmrLeaf::V0(LeafDataV0 {
                block_number: i,
                block_hash: H256::from_low_u64_be(i as u64 + 1000),
                state_root: if i == STATE_LEAF_INDEX as u32 {
                    honest_state_root
                } else {
                    H256::from_low_u64_be(i as u64 + 2000)
                },
                extrinsics_root: H256::default(),
            })
        })
        .collect();
    let honest_leaf_encodings: Vec<Vec<u8>> = honest_leaves.iter().map(Encode::encode).collect();
    let honest_store = MemStore::<TestNode>::default();
    let honest_mmr = build_mmr(&honest_store, &honest_leaf_encodings);
    let honest_mmr_root = mmr_root(&honest_mmr);
    MMR_ROOTS.with(|roots| {
        roots
            .borrow_mut()
            .insert(LEAF_COUNT as u32, honest_mmr_root)
    });

    let honest_mmr_root_proof = MmrRootProof {
        mmr_proof: mmr_leaf_proof(
            &honest_mmr,
            LEAF_COUNT,
            STATE_LEAF_INDEX,
            EncodableOpaqueLeaf::from_leaf(&honest_leaves[STATE_LEAF_INDEX as usize]),
            LEAF_COUNT as u32,
        ),
        mmr_root_storage_proof: MmrRootStorageProof::from(honest_mmr_root_storage_proof),
    };

    let mut ext = new_test_ext_with_extensions();
    ext.register_extension(FraudProofExtension::new(Arc::new(
        StubFraudProofHostFunctions {
            xdm_mmr_proof: honest_xdm_leaf_proof.encode(),
        },
    )));
    ext.execute_with(|| {
        let invalid_bundles_proof = InvalidBundlesProof {
            bundle_index: 0,
            invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
            is_good_invalid_fraud_proof: true,
            proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                extrinsic_proof: extrinsic_proof.clone(),
                mmr_root_proof: Some(honest_mmr_root_proof.clone()),
            },
        };

        let result = verify_invalid_bundles_fraud_proof::<
            Block,
            DomainHeader,
            H256,
            Balance,
            TestStorageKeyProvider,
            TestMmrProofVerifier,
        >(
            bad_receipt.clone(),
            bad_receipt.clone(),
            &invalid_bundles_proof,
            DOMAIN_ID,
            H256::random(),
            Vec::new(),
        );

        assert!(
            matches!(result, Err(VerificationError::InvalidProof)),
            "a valid XDM must not be provable as invalid, got {result:?}"
        );
    });

    // A claimed number equal to the bad receipt's consensus block is in range, a later one isn't.
    let boundary_receipt = crafted_receipt(
        LEAF_COUNT as u32,
        H256::random(),
        H256::random(),
        vec![InboxedBundle::valid(H256::random(), bundle_extrinsic_root)],
    );
    let mut ext = new_test_ext_with_extensions();
    ext.register_extension(FraudProofExtension::new(Arc::new(
        StubFraudProofHostFunctions {
            xdm_mmr_proof: honest_xdm_leaf_proof.encode(),
        },
    )));
    ext.execute_with(|| {
        let invalid_bundles_proof = InvalidBundlesProof {
            bundle_index: 0,
            invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
            is_good_invalid_fraud_proof: true,
            proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                extrinsic_proof: extrinsic_proof.clone(),
                mmr_root_proof: Some(honest_mmr_root_proof.clone()),
            },
        };
        let result = verify_invalid_bundles_fraud_proof::<
            Block,
            DomainHeader,
            H256,
            Balance,
            TestStorageKeyProvider,
            TestMmrProofVerifier,
        >(
            boundary_receipt.clone(),
            boundary_receipt.clone(),
            &invalid_bundles_proof,
            DOMAIN_ID,
            H256::random(),
            Vec::new(),
        );
        assert!(
            matches!(result, Err(VerificationError::InvalidProof)),
            "a claimed number equal to the receipt consensus block must be valid, got {result:?}"
        );
    });

    let out_of_range_receipt = crafted_receipt(
        LEAF_COUNT as u32 - 1,
        H256::random(),
        H256::random(),
        vec![InboxedBundle::valid(H256::random(), bundle_extrinsic_root)],
    );
    let mut ext = new_test_ext_with_extensions();
    ext.register_extension(FraudProofExtension::new(Arc::new(
        StubFraudProofHostFunctions {
            xdm_mmr_proof: honest_xdm_leaf_proof.encode(),
        },
    )));
    ext.execute_with(|| {
        let invalid_bundles_proof = InvalidBundlesProof {
            bundle_index: 0,
            invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
            is_good_invalid_fraud_proof: true,
            proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                extrinsic_proof: extrinsic_proof.clone(),
                mmr_root_proof: None,
            },
        };
        let result = verify_invalid_bundles_fraud_proof::<
            Block,
            DomainHeader,
            H256,
            Balance,
            TestStorageKeyProvider,
            TestMmrProofVerifier,
        >(
            out_of_range_receipt.clone(),
            out_of_range_receipt.clone(),
            &invalid_bundles_proof,
            DOMAIN_ID,
            H256::random(),
            Vec::new(),
        );
        assert!(
            result.is_ok(),
            "a claimed number after the receipt consensus block must classify the XDM invalid, got {result:?}"
        );
    });
}

/// A fraud proof is only accepted for a receipt of the domain it names.
#[test]
fn cross_domain_bad_receipt_hash_is_rejected() {
    let mut ext = new_test_ext_with_extensions();
    ext.execute_with(|| {
        let other_domain: DomainId =
            register_genesis_domain_with_chain_id(0u128, 1, "other-domain", 4001);
        let honest_domain: DomainId =
            register_genesis_domain_with_chain_id(1u128, 1, "honest-domain", 4002);
        let other_operator: OperatorId = 0;
        let honest_operator: OperatorId = 1;
        assert_ne!(other_domain, honest_domain);

        // Domain 1 has its own receipt at height 1.
        let chain_height = 5u32;
        let receipt_height = 1u32;
        extend_block_tree_from_zero(honest_domain, honest_operator, chain_height + 2);
        assert_eq!(HeadReceiptNumber::<Test>::get(honest_domain), chain_height);
        let honest_receipt_hash = BlockTree::<Test>::get(honest_domain, receipt_height).unwrap();

        // A receipt for domain 0 at height 1.
        let (digest_key, digest_value) = (
            sp_domains::system_digest_final_key(),
            sp_runtime::generic::Digest::default().encode(),
        );
        let (other_state_root, digest_storage_proof) = trie_with_key(digest_key, digest_value);
        let other_genesis_hash = get_block_tree_node_at::<Test>(other_domain, 0)
            .unwrap()
            .execution_receipt
            .hash::<DomainHashingFor<Test>>();
        let other_receipt = crafted_receipt(1, other_genesis_hash, other_state_root, Vec::new());
        let other_receipt_hash = other_receipt.hash::<DomainHashingFor<Test>>();

        let bundle = create_dummy_bundle_with_receipts(
            other_domain,
            other_operator,
            H256::random(),
            other_receipt,
        );
        assert_ok!(Domains::submit_bundle(
            DomainOrigin::ValidatedUnsigned.into(),
            bundle,
        ));
        assert!(BlockTreeNodes::<Test>::get(other_receipt_hash).is_some());

        // The fraud proof is valid for the receipt's own domain.
        let genuine_proof = FraudProof {
            domain_id: other_domain,
            bad_receipt_hash: other_receipt_hash,
            maybe_mmr_proof: None,
            maybe_domain_runtime_code_proof: None,
            proof: FraudProofVariant::InvalidDomainBlockHash(InvalidDomainBlockHashProof {
                digest_storage_proof: digest_storage_proof.clone(),
            }),
        };
        assert_ok!(Domains::validate_fraud_proof(&genuine_proof));

        // The same receipt hash with domain 1's ID.
        let fraud_proof = FraudProof {
            domain_id: honest_domain,
            bad_receipt_hash: other_receipt_hash,
            maybe_mmr_proof: None,
            maybe_domain_runtime_code_proof: None,
            proof: FraudProofVariant::InvalidDomainBlockHash(InvalidDomainBlockHashProof {
                digest_storage_proof,
            }),
        };

        assert_eq!(
            Domains::validate_fraud_proof(&fraud_proof),
            Err(FraudProofError::BadReceiptNotOfDomain)
        );

        let err = Domains::submit_fraud_proof(
            DomainOrigin::ValidatedUnsigned.into(),
            Box::new(fraud_proof),
        )
        .map_err(|e| e.error)
        .unwrap_err();
        assert_eq!(
            err,
            crate::Error::<Test>::FraudProof(FraudProofError::BadReceiptNotOfDomain).into()
        );

        assert_ok!(Domains::freeze_domain(
            SystemOrigin::Root.into(),
            honest_domain
        ));
        let err = Domains::prune_domain_execution_receipt(
            SystemOrigin::Root.into(),
            honest_domain,
            other_receipt_hash,
        )
        .map_err(|e| e.error)
        .unwrap_err();
        assert_eq!(
            err,
            crate::Error::<Test>::FraudProof(FraudProofError::BadReceiptNotOfDomain).into()
        );

        // Nothing was pruned or slashed.
        assert_eq!(
            BlockTree::<Test>::get(honest_domain, receipt_height),
            Some(honest_receipt_hash)
        );
        assert_eq!(HeadReceiptNumber::<Test>::get(honest_domain), chain_height);
        assert!(
            !PendingSlashes::<Test>::get(honest_domain)
                .unwrap_or_default()
                .contains(&honest_operator),
            "the honest operator must not be marked as pending slash"
        );
        assert_eq!(
            BlockTree::<Test>::get(other_domain, 1),
            Some(other_receipt_hash),
            "the other domain must be untouched"
        );
    });
}

/// A confirmed receipt can't be targeted by a fraud proof or pruned.
#[test]
fn confirmed_bad_receipt_is_rejected() {
    let mut ext = new_test_ext_with_extensions();
    ext.execute_with(|| {
        let domain_id = register_genesis_domain_with_chain_id(0u128, 1, "domain", 4001);
        extend_block_tree_from_zero(domain_id, 0, 5);
        let head_receipt_number = HeadReceiptNumber::<Test>::get(domain_id);

        // Confirming a receipt normally removes it from the block tree, so mark it as confirmed
        // directly.
        let BlockTreeNode {
            execution_receipt, ..
        } = get_block_tree_node_at::<Test>(domain_id, 1).unwrap();
        let receipt_hash = execution_receipt.hash::<DomainHashingFor<Test>>();
        LatestConfirmedDomainExecutionReceipt::<Test>::insert(domain_id, execution_receipt);

        let fraud_proof = FraudProof {
            domain_id,
            bad_receipt_hash: receipt_hash,
            maybe_mmr_proof: None,
            maybe_domain_runtime_code_proof: None,
            proof: FraudProofVariant::InvalidDomainBlockHash(InvalidDomainBlockHashProof {
                digest_storage_proof: StorageProof::empty(),
            }),
        };
        assert_eq!(
            Domains::validate_fraud_proof(&fraud_proof),
            Err(FraudProofError::BadReceiptAlreadyConfirmed)
        );

        let already_confirmed =
            crate::Error::<Test>::FraudProof(FraudProofError::BadReceiptAlreadyConfirmed).into();
        let err = Domains::submit_fraud_proof(
            DomainOrigin::ValidatedUnsigned.into(),
            Box::new(fraud_proof),
        )
        .map_err(|e| e.error)
        .unwrap_err();
        assert_eq!(err, already_confirmed);

        assert_ok!(Domains::freeze_domain(SystemOrigin::Root.into(), domain_id));
        let err = Domains::prune_domain_execution_receipt(
            SystemOrigin::Root.into(),
            domain_id,
            receipt_hash,
        )
        .map_err(|e| e.error)
        .unwrap_err();
        assert_eq!(err, already_confirmed);

        assert_eq!(
            BlockTree::<Test>::get(domain_id, 1),
            Some(receipt_hash),
            "the confirmed receipt must be untouched"
        );
        assert_eq!(
            HeadReceiptNumber::<Test>::get(domain_id),
            head_receipt_number
        );
    });
}

/// Trailing bytes in the opaque MMR leaf don't change the verification result: the leaf is re-encoded
/// before it's hashed.
#[test]
fn trailing_leaf_byte_cannot_break_invalid_xdm_equivalence() {
    const LEAF_COUNT: u64 = 16;
    const XDM_LEAF_INDEX: u64 = 10;
    const STATE_LEAF_INDEX: u64 = 5;

    let leaves: Vec<MmrLeaf<u32, H256>> = (0..LEAF_COUNT as u32)
        .map(|i| {
            MmrLeaf::V0(LeafDataV0 {
                block_number: i,
                block_hash: H256::from_low_u64_be(i as u64 + 1000),
                state_root: H256::from_low_u64_be(i as u64 + 2000),
                extrinsics_root: H256::default(),
            })
        })
        .collect();
    let leaf_encodings: Vec<Vec<u8>> = leaves.iter().map(Encode::encode).collect();
    let store = MemStore::<TestNode>::default();
    let mmr = build_mmr(&store, &leaf_encodings);
    let live_mmr_root = mmr_root(&mmr);

    let xdm_leaf = leaves[XDM_LEAF_INDEX as usize].clone();
    let mut trailing_bytes = xdm_leaf.encode();
    trailing_bytes.push(0xAB);
    let trailing_leaf = EncodableOpaqueLeaf(trailing_bytes);
    let canonical_leaf = EncodableOpaqueLeaf::from_leaf(&xdm_leaf);
    assert_ne!(trailing_leaf, canonical_leaf);

    // Both decode to the same leaf.
    assert_eq!(
        trailing_leaf
            .clone()
            .into_opaque_leaf()
            .try_decode::<MmrLeaf<u32, H256>>(),
        Some(xdm_leaf.clone())
    );

    let claim = LEAF_COUNT as u32;
    let canonical_proof = mmr_leaf_proof(&mmr, LEAF_COUNT, XDM_LEAF_INDEX, canonical_leaf, claim);
    let trailing_proof = mmr_leaf_proof(&mmr, LEAF_COUNT, XDM_LEAF_INDEX, trailing_leaf, claim);

    assert!(
        TestMmrProofVerifier::verify_proof_stateless(live_mmr_root, canonical_proof.clone())
            .is_some(),
        "the re-encoded leaf must verify against the live root (operator path)"
    );
    assert!(
        TestMmrProofVerifier::verify_proof_stateless(live_mmr_root, trailing_proof.clone())
            .is_some(),
        "the trailing-byte leaf must verify with its canonical re-encoding (verifier path)"
    );

    // Bundle commitment and receipt.
    let opaque_extrinsic =
        OpaqueExtrinsic::try_from_encoded_extrinsic(&b"relay_message".to_vec().encode()).unwrap();
    let (bundle_extrinsic_root, extrinsic_proof) =
        trie_with_key(Compact(0u32).encode(), opaque_extrinsic.encode());
    let bad_receipt = crafted_receipt(
        LEAF_COUNT as u32 + 1,
        H256::random(),
        H256::random(),
        vec![InboxedBundle::valid(H256::random(), bundle_extrinsic_root)],
    );

    // MMR root storage proof for the root of 16 leaves.
    let (honest_state_root, honest_mmr_root_storage_proof) = trie_with_key(
        mmr_root_storage_key(LEAF_COUNT as u32),
        live_mmr_root.encode(),
    );
    let honest_leaves: Vec<MmrLeaf<u32, H256>> = (0..LEAF_COUNT as u32)
        .map(|i| {
            MmrLeaf::V0(LeafDataV0 {
                block_number: i,
                block_hash: H256::from_low_u64_be(i as u64 + 1000),
                state_root: if i == STATE_LEAF_INDEX as u32 {
                    honest_state_root
                } else {
                    H256::from_low_u64_be(i as u64 + 2000)
                },
                extrinsics_root: H256::default(),
            })
        })
        .collect();
    let honest_leaf_encodings: Vec<Vec<u8>> = honest_leaves.iter().map(Encode::encode).collect();
    let honest_store = MemStore::<TestNode>::default();
    let honest_mmr = build_mmr(&honest_store, &honest_leaf_encodings);
    let honest_mmr_root = mmr_root(&honest_mmr);
    MMR_ROOTS.with(|roots| {
        roots
            .borrow_mut()
            .insert(LEAF_COUNT as u32, honest_mmr_root)
    });
    let honest_mmr_root_proof = MmrRootProof {
        mmr_proof: mmr_leaf_proof(
            &honest_mmr,
            LEAF_COUNT,
            STATE_LEAF_INDEX,
            EncodableOpaqueLeaf::from_leaf(&honest_leaves[STATE_LEAF_INDEX as usize]),
            LEAF_COUNT as u32,
        ),
        mmr_root_storage_proof: MmrRootStorageProof::from(honest_mmr_root_storage_proof),
    };

    // A fraud proof claiming the valid XDM is invalid is rejected.
    let case1 = {
        let mut ext = new_test_ext_with_extensions();
        ext.register_extension(FraudProofExtension::new(Arc::new(
            StubFraudProofHostFunctions {
                xdm_mmr_proof: trailing_proof.encode(),
            },
        )));
        ext.execute_with(|| {
            let invalid_bundles_proof = InvalidBundlesProof {
                bundle_index: 0,
                invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
                is_good_invalid_fraud_proof: true,
                proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                    extrinsic_proof: extrinsic_proof.clone(),
                    mmr_root_proof: Some(honest_mmr_root_proof.clone()),
                },
            };
            verify_invalid_bundles_fraud_proof::<
                Block,
                DomainHeader,
                H256,
                Balance,
                TestStorageKeyProvider,
                TestMmrProofVerifier,
            >(
                bad_receipt.clone(),
                bad_receipt.clone(),
                &invalid_bundles_proof,
                DOMAIN_ID,
                H256::random(),
                Vec::new(),
            )
        })
    };

    // A fraud proof claiming the XDM is valid is accepted when the receipt marked it invalid.
    let invalid_mark_receipt = crafted_receipt(
        LEAF_COUNT as u32 + 1,
        H256::random(),
        H256::random(),
        vec![InboxedBundle::invalid(
            InvalidBundleType::InvalidXDM(0),
            bundle_extrinsic_root,
        )],
    );
    let case2 = {
        let mut ext = new_test_ext_with_extensions();
        ext.register_extension(FraudProofExtension::new(Arc::new(
            StubFraudProofHostFunctions {
                xdm_mmr_proof: trailing_proof.encode(),
            },
        )));
        ext.execute_with(|| {
            let invalid_bundles_proof = InvalidBundlesProof {
                bundle_index: 0,
                invalid_bundle_type: InvalidBundleType::InvalidXDM(0),
                is_good_invalid_fraud_proof: false,
                proof_data: InvalidBundlesProofData::InvalidXDMProofData {
                    extrinsic_proof: extrinsic_proof.clone(),
                    mmr_root_proof: Some(honest_mmr_root_proof.clone()),
                },
            };
            verify_invalid_bundles_fraud_proof::<
                Block,
                DomainHeader,
                H256,
                Balance,
                TestStorageKeyProvider,
                TestMmrProofVerifier,
            >(
                invalid_mark_receipt.clone(),
                invalid_mark_receipt.clone(),
                &invalid_bundles_proof,
                DOMAIN_ID,
                H256::random(),
                Vec::new(),
            )
        })
    };

    assert!(
        matches!(case1, Err(VerificationError::InvalidProof)),
        "a valid XDM with a trailing-byte leaf must not be provable invalid, got {case1:?}"
    );
    assert!(
        case2.is_ok(),
        "the honest challenge of an InvalidXDM mark must be accepted, got {case2:?}"
    );
}
