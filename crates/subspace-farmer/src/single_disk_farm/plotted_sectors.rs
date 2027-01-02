use crate::farm::{FarmError, PlottedSectors};
use async_lock::RwLock as AsyncRwLock;
use async_trait::async_trait;
use futures::{Stream, StreamExt, stream};
use std::sync::Arc;
use subspace_core_primitives::PublicKey;
use subspace_core_primitives::pieces::PieceOffset;
use subspace_core_primitives::sectors::SectorId;
use subspace_farmer_components::FarmerProtocolInfo;
use subspace_farmer_components::plotting::PlottedSector;
use subspace_farmer_components::sector::SectorMetadataChecksummed;

/// Getter for single disk plotted sectors
#[derive(Debug)]
pub struct SingleDiskPlottedSectors {
    pub(super) public_key: PublicKey,
    pub(super) pieces_in_sector: u16,
    pub(super) farmer_protocol_info: FarmerProtocolInfo,
    pub(super) sectors_metadata: Arc<AsyncRwLock<Vec<SectorMetadataChecksummed>>>,
}

#[async_trait]
impl PlottedSectors for SingleDiskPlottedSectors {
    async fn get(
        &self,
    ) -> Result<
        Box<dyn Stream<Item = Result<PlottedSector, FarmError>> + Unpin + Send + '_>,
        FarmError,
    > {
        let public_key_hash = self.public_key.hash();
        let num_sectors = self.sectors_metadata.read().await.len();
        // Sector metadata is cloned one at a time as the stream is consumed rather than all of it
        // upfront, sectors are never removed, so all of them up to `num_sectors` will be found.
        // Invalidated sectors are skipped since their pieces can't be read.
        Ok(Box::new(Box::pin(
            stream::iter((0..).zip(0..num_sectors)).filter_map(
                move |(sector_index, index)| async move {
                    let sector_metadata = self
                        .sectors_metadata
                        .read()
                        .await
                        .get(index)
                        .filter(|sector_metadata| !sector_metadata.is_invalidated())?
                        .clone();

                    let sector_id =
                        SectorId::new(public_key_hash, sector_index, sector_metadata.history_size);

                    let mut piece_indexes = Vec::with_capacity(usize::from(self.pieces_in_sector));
                    (PieceOffset::ZERO..)
                        .take(usize::from(self.pieces_in_sector))
                        .map(|piece_offset| {
                            sector_id.derive_piece_index(
                                piece_offset,
                                sector_metadata.history_size,
                                self.farmer_protocol_info.max_pieces_in_sector,
                                self.farmer_protocol_info.recent_segments,
                                self.farmer_protocol_info.recent_history_fraction,
                            )
                        })
                        .collect_into(&mut piece_indexes);

                    Some(Ok(PlottedSector {
                        sector_id,
                        sector_index,
                        sector_metadata,
                        piece_indexes,
                    }))
                },
            ),
        )))
    }
}
