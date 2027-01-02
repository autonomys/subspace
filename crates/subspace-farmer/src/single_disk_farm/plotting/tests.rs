use crate::single_disk_farm::Handlers;
use crate::single_disk_farm::plotting::send_plotting_notifications;
use crate::single_disk_farm::test_utils::{
    MIN_SECTOR_LIFETIME, MockNodeClient, history_size, sector_metadata, segment_header,
};
use async_lock::RwLock as AsyncRwLock;
use futures::channel::mpsc;
use futures::executor::block_on;
use futures::{FutureExt, StreamExt, join};
use std::sync::Arc;
use subspace_core_primitives::hashes::Blake3Hash;
use subspace_core_primitives::segments::SegmentIndex;
use tokio::sync::watch;

#[test]
fn invalidated_sector_is_replotted_before_expiration() {
    let history_size = history_size(100);
    let segment_index = history_size.segment_index();
    let sectors_metadata = Arc::new(AsyncRwLock::new(vec![
        sector_metadata(0, history_size),
        sector_metadata(1, history_size),
    ]));
    let handlers = Handlers::default();
    let (archived_segments_sender, archived_segments_receiver) =
        watch::channel(segment_header(segment_index));
    let (sectors_to_plot_sender, mut sectors_to_plot_receiver) = mpsc::channel(1);

    let mut send_plotting_notifications_fut = Box::pin(send_plotting_notifications(
        Blake3Hash::default(),
        0..0,
        2,
        MIN_SECTOR_LIFETIME,
        &MockNodeClient,
        &handlers,
        Arc::clone(&sectors_metadata),
        archived_segments_receiver,
        sectors_to_plot_sender,
        &None,
    ));

    // Both sectors were just plotted, so this only determines when they expire
    assert!(
        send_plotting_notifications_fut
            .as_mut()
            .now_or_never()
            .is_none()
    );
    assert!(sectors_to_plot_receiver.try_recv().is_err());

    sectors_metadata.write_blocking()[1].invalidate();
    archived_segments_sender
        .send(segment_header(segment_index + SegmentIndex::ONE))
        .unwrap();
    // The future finishes after processing the last segment
    drop(archived_segments_sender);

    let (result, sectors_to_plot) = block_on(async {
        join!(
            send_plotting_notifications_fut,
            // Dropping the sector acknowledges it
            sectors_to_plot_receiver
                .map(|sector_to_plot| sector_to_plot.sector_index)
                .collect::<Vec<_>>()
        )
    });
    result.unwrap();
    assert_eq!(sectors_to_plot, vec![1]);
}
