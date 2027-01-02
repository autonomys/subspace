use crate::farm::{FarmingError, FarmingNotification};
use crate::single_disk_farm::Handlers;
use crate::single_disk_farm::farming::{FarmingOptions, NON_FATAL_ERROR_LIMIT, PlotAudit, farming};
use crate::single_disk_farm::test_utils::{MockNodeClient, PIECES_IN_SECTOR, sector_metadata};
use async_lock::RwLock as AsyncRwLock;
use futures::channel::mpsc;
use futures::executor::block_on;
use parking_lot::Mutex;
use rayon::ThreadPoolBuilder;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::{assert_matches, io};
use subspace_core_primitives::PublicKey;
use subspace_core_primitives::hashes::Blake3Hash;
use subspace_core_primitives::pieces::Record;
use subspace_core_primitives::sectors::SectorIndex;
use subspace_core_primitives::segments::HistorySize;
use subspace_core_primitives::solutions::SolutionRange;
use subspace_erasure_coding::ErasureCoding;
use subspace_farmer_components::ReadAtSync;
use subspace_farmer_components::auditing::AuditingError;
use subspace_farmer_components::reading::ReadSectorRecordChunksMode;
use subspace_farmer_components::sector::sector_size;
use subspace_kzg::Kzg;
use subspace_proof_of_space::shim::ShimTable;
use subspace_rpc_primitives::SlotInfo;

/// Plot filled with zeroes, where some of the sectors can't be read
struct MockPlot {
    unreadable_sectors: &'static [SectorIndex],
}

impl ReadAtSync for MockPlot {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        let sector_index =
            SectorIndex::try_from(offset / sector_size(PIECES_IN_SECTOR) as u64).unwrap();
        if self.unreadable_sectors.contains(&sector_index) {
            return Err(io::Error::other("Unreadable"));
        }

        buf.fill(0);
        Ok(())
    }
}

/// Farm `slots_count` slots, returns the result, sectors that were invalidated and the number of
/// notifications about non-fatal errors
fn farm_slots(
    plot: MockPlot,
    solution_range: SolutionRange,
    slots_count: usize,
) -> (Result<(), FarmingError>, Vec<SectorIndex>, usize) {
    let sectors_metadata = Arc::new(AsyncRwLock::new(
        (0..3)
            .map(|sector_index| sector_metadata(sector_index, HistorySize::ONE))
            .collect::<Vec<_>>(),
    ));

    let handlers = Arc::new(Handlers::default());
    let non_fatal_errors = Arc::<Mutex<usize>>::default();
    let _handler_id = handlers.farming_notification.add(Arc::new({
        let non_fatal_errors = Arc::clone(&non_fatal_errors);

        move |farming_notification| {
            if let FarmingNotification::NonFatalError(error) = farming_notification {
                assert!(!error.is_fatal());
                *non_fatal_errors.lock() += 1;
            }
        }
    }));

    // The sender is dropped, so farming stops after the last slot
    let slot_info_notifications = {
        let (mut slot_info_sender, slot_info_receiver) = mpsc::channel(slots_count);
        for _ in 0..slots_count {
            slot_info_sender
                .try_send(SlotInfo {
                    slot_number: 1,
                    global_challenge: Blake3Hash::default(),
                    solution_range,
                    voting_solution_range: solution_range,
                })
                .unwrap();
        }
        slot_info_receiver
    };

    let result = block_on(farming::<ShimTable, _, _>(FarmingOptions {
        public_key: PublicKey::default(),
        reward_address: PublicKey::default(),
        node_client: MockNodeClient,
        plot_audit: PlotAudit::new(plot),
        sectors_metadata: Arc::clone(&sectors_metadata),
        kzg: Kzg::new(),
        erasure_coding: ErasureCoding::new(
            NonZeroUsize::new(Record::NUM_S_BUCKETS.ilog2() as usize).unwrap(),
        )
        .unwrap(),
        handlers,
        sectors_being_modified: Arc::default(),
        slot_info_notifications,
        thread_pool: ThreadPoolBuilder::new().num_threads(1).build().unwrap(),
        read_sector_record_chunks_mode: ReadSectorRecordChunksMode::ConcurrentChunks,
        global_mutex: Arc::default(),
        metrics: None,
        cutover: None,
    }));

    let invalidated_sectors = sectors_metadata
        .read_blocking()
        .iter()
        .filter(|sector_metadata| sector_metadata.is_invalidated())
        .map(|sector_metadata| sector_metadata.sector_index)
        .collect();
    let non_fatal_errors = *non_fatal_errors.lock();

    (result, invalidated_sectors, non_fatal_errors)
}

#[test]
fn unreadable_sector_is_replotted() {
    let (result, invalidated_sectors, non_fatal_errors) = farm_slots(
        MockPlot {
            unreadable_sectors: &[1],
        },
        // No solution candidates
        SolutionRange::MIN,
        1,
    );

    result.unwrap();
    assert_eq!(invalidated_sectors, vec![1]);
    assert_eq!(non_fatal_errors, 1);
}

#[test]
fn unreadable_plot_is_fatal_if_persistent() {
    let unreadable_plot = || MockPlot {
        unreadable_sectors: &[0, 1, 2],
    };

    // Sectors are not replotted, since it is not clear that the problem is with them
    let (result, invalidated_sectors, non_fatal_errors) = farm_slots(
        unreadable_plot(),
        SolutionRange::MIN,
        NON_FATAL_ERROR_LIMIT - 1,
    );
    result.unwrap();
    assert!(invalidated_sectors.is_empty());
    assert_eq!(non_fatal_errors, NON_FATAL_ERROR_LIMIT - 1);

    let (result, invalidated_sectors, _non_fatal_errors) =
        farm_slots(unreadable_plot(), SolutionRange::MIN, NON_FATAL_ERROR_LIMIT);
    assert_matches!(
        result,
        Err(FarmingError::LowLevelAuditing(
            AuditingError::PlotReading { .. }
        ))
    );
    assert!(invalidated_sectors.is_empty());
}

#[test]
fn sector_with_corrupted_contents_map_is_replotted() {
    // Every chunk is a solution candidate, but sector contents map filled with zeroes has an
    // invalid checksum
    let (result, invalidated_sectors, non_fatal_errors) = farm_slots(
        MockPlot {
            unreadable_sectors: &[],
        },
        SolutionRange::MAX,
        1,
    );

    result.unwrap();
    assert_eq!(invalidated_sectors, vec![0, 1, 2]);
    assert_eq!(non_fatal_errors, 3);
}
