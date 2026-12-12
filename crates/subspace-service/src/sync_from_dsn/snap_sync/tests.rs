use crate::sync_from_dsn::snap_sync::sync_segment_headers;
use crate::sync_from_dsn::test_utils::{connected_client, header, peer_with_handler, response};
use parking_lot::RwLock;
use sc_client_api::AuxStore;
use sc_consensus_subspace::archiver::SegmentHeadersStore;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use subspace_core_primitives::segments::SegmentIndex;
use subspace_networking::protocols::request_response::handlers::segment_header::{
    SegmentHeaderBySegmentIndexesRequestHandler, SegmentHeaderRequest,
};

#[derive(Default)]
struct MemAuxStore {
    store: RwLock<HashMap<Vec<u8>, Vec<u8>>>,
}

impl AuxStore for MemAuxStore {
    fn insert_aux<
        'a,
        'b: 'a,
        'c: 'a,
        I: IntoIterator<Item = &'a (&'c [u8], &'c [u8])>,
        D: IntoIterator<Item = &'a &'b [u8]>,
    >(
        &self,
        insert: I,
        delete: D,
    ) -> sp_blockchain::Result<()> {
        let mut storage = self.store.write();
        for (key, value) in insert {
            storage.insert(key.to_vec(), value.to_vec());
        }
        for key in delete {
            storage.remove(*key);
        }
        Ok(())
    }

    fn get_aux(&self, key: &[u8]) -> sp_blockchain::Result<Option<Vec<u8>>> {
        Ok(self.store.read().get(key).cloned())
    }
}

#[tokio::test]
async fn segment_headers_sync_retries_failed_downloads() {
    let mut history = Vec::new();
    for index in 0..=3 {
        history.push(header(index, history.last().copied()));
    }
    let huge = header(u64::MAX, None);
    // Peers claim a tip the downloader refuses until this is cleared
    let claim_huge_tip = Arc::new(AtomicBool::new(true));
    let last_segment_headers_requests = Arc::new(AtomicUsize::new(0));

    let mut addresses = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..3 {
        let history = history.clone();
        let claim_huge_tip = Arc::clone(&claim_huge_tip);
        let last_segment_headers_requests = Arc::clone(&last_segment_headers_requests);
        let (node, address) = peer_with_handler(
            SegmentHeaderBySegmentIndexesRequestHandler::create(move |_, request| {
                if matches!(request, SegmentHeaderRequest::LastSegmentHeaders { .. }) {
                    last_segment_headers_requests.fetch_add(1, Ordering::SeqCst);
                }
                let response = if claim_huge_tip.load(Ordering::SeqCst) {
                    response(&[huge], request)
                } else {
                    response(&history, request)
                };
                async move { Some(response) }
            }),
        )
        .await;
        peers.push(node);
        addresses.push(address);
    }
    let node = connected_client(addresses).await;

    let segment_headers_store =
        SegmentHeadersStore::new(Arc::new(MemAuxStore::default()), 100).unwrap();
    segment_headers_store
        .add_segment_headers(&history[..1])
        .unwrap();

    let sync = sync_segment_headers(&segment_headers_store, &node, Duration::from_millis(100));
    tokio::pin!(sync);

    // Each download asks every peer for its last segment headers once, so more requests than
    // peers means a failed download was retried
    tokio::time::timeout(Duration::from_secs(60), async {
        tokio::select! {
            result = &mut sync => {
                panic!("Segment headers sync ended after a failed download: {result:?}");
            }
            () = async {
                while last_segment_headers_requests.load(Ordering::SeqCst) <= peers.len() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            } => {}
        }
    })
    .await
    .expect("failed download was not retried");

    claim_huge_tip.store(false, Ordering::SeqCst);

    tokio::time::timeout(Duration::from_secs(60), sync)
        .await
        .expect("segment headers sync timed out")
        .unwrap();
    assert_eq!(
        segment_headers_store.max_segment_index(),
        Some(SegmentIndex::new(3))
    );
}
