use crate::node_client::NodeClient;
use async_trait::async_trait;
use futures::Stream;
use std::num::NonZeroU64;
use std::pin::Pin;
use std::time::Duration;
use subspace_core_primitives::hashes::Blake3Hash;
use subspace_core_primitives::pieces::{Piece, PieceIndex, Record};
use subspace_core_primitives::sectors::SectorIndex;
use subspace_core_primitives::segments::{
    ArchivedBlockProgress, HistorySize, LastArchivedBlock, SegmentHeader, SegmentIndex,
};
use subspace_farmer_components::FarmerProtocolInfo;
use subspace_farmer_components::sector::{SectorMetadata, SectorMetadataChecksummed};
use subspace_rpc_primitives::{
    FarmerAppInfo, RewardSignatureResponse, RewardSigningInfo, SlotInfo, SolutionResponse,
};

/// Sector with two pieces has as many chunks as there are s-buckets
pub(super) const PIECES_IN_SECTOR: u16 = 2;
pub(super) const MIN_SECTOR_LIFETIME: HistorySize = HistorySize::new(NonZeroU64::new(4).unwrap());

pub(super) fn history_size(history_size: u64) -> HistorySize {
    HistorySize::from(NonZeroU64::new(history_size).unwrap())
}

pub(super) fn segment_header(segment_index: SegmentIndex) -> SegmentHeader {
    SegmentHeader::V0 {
        segment_index,
        segment_commitment: Default::default(),
        prev_segment_header_hash: Blake3Hash::default(),
        last_archived_block: LastArchivedBlock {
            number: 0,
            archived_progress: ArchivedBlockProgress::Complete,
        },
    }
}

pub(super) fn sector_metadata(
    sector_index: SectorIndex,
    history_size: HistorySize,
) -> SectorMetadataChecksummed {
    SectorMetadataChecksummed::from(SectorMetadata {
        sector_index,
        pieces_in_sector: PIECES_IN_SECTOR,
        s_bucket_sizes: Box::new([1; Record::NUM_S_BUCKETS]),
        history_size,
    })
}

/// Node client that knows headers of all segments
#[derive(Debug)]
pub(super) struct MockNodeClient;

#[async_trait]
impl NodeClient for MockNodeClient {
    async fn farmer_app_info(&self) -> anyhow::Result<FarmerAppInfo> {
        Ok(FarmerAppInfo {
            genesis_hash: [0; 32],
            dsn_bootstrap_nodes: Vec::new(),
            syncing: false,
            farming_timeout: Duration::MAX,
            protocol_info: FarmerProtocolInfo {
                history_size: HistorySize::ONE,
                max_pieces_in_sector: PIECES_IN_SECTOR,
                recent_segments: HistorySize::ONE,
                recent_history_fraction: (HistorySize::ONE, HistorySize::ONE),
                min_sector_lifetime: MIN_SECTOR_LIFETIME,
            },
        })
    }

    async fn subscribe_slot_info(
        &self,
    ) -> anyhow::Result<Pin<Box<dyn Stream<Item = SlotInfo> + Send + 'static>>> {
        unimplemented!()
    }

    async fn submit_solution_response(
        &self,
        _solution_response: SolutionResponse,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    async fn subscribe_reward_signing(
        &self,
    ) -> anyhow::Result<Pin<Box<dyn Stream<Item = RewardSigningInfo> + Send + 'static>>> {
        unimplemented!()
    }

    async fn submit_reward_signature(
        &self,
        _reward_signature: RewardSignatureResponse,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }

    async fn subscribe_archived_segment_headers(
        &self,
    ) -> anyhow::Result<Pin<Box<dyn Stream<Item = SegmentHeader> + Send + 'static>>> {
        unimplemented!()
    }

    async fn segment_headers(
        &self,
        segment_indices: Vec<SegmentIndex>,
    ) -> anyhow::Result<Vec<Option<SegmentHeader>>> {
        Ok(segment_indices
            .into_iter()
            .map(|segment_index| Some(segment_header(segment_index)))
            .collect())
    }

    async fn piece(&self, _piece_index: PieceIndex) -> anyhow::Result<Option<Piece>> {
        unimplemented!()
    }

    async fn acknowledge_archived_segment_header(
        &self,
        _segment_index: SegmentIndex,
    ) -> anyhow::Result<()> {
        unimplemented!()
    }
}
