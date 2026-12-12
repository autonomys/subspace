use crate::sync_from_dsn::segment_header_downloader::SegmentHeaderDownloader;
use crate::sync_from_dsn::test_utils::{
    connected_client, header, peer, peer_with_handler, response,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use subspace_core_primitives::segments::{SegmentHeader, SegmentIndex};
use subspace_networking::protocols::request_response::handlers::segment_header::{
    SegmentHeaderBySegmentIndexesRequestHandler, SegmentHeaderRequest,
};

#[tokio::test]
async fn segment_header_regression() {
    // Make an ordinary cargo test run exercise the security regression.
    let case = std::env::var("SEGMENT_HEADER_CASE").unwrap_or_else(|_| "huge".to_string());
    let mut history = Vec::new();
    for index in 0..=3 {
        history.push(header(index, history.last().copied()));
    }
    let huge = header(u64::MAX, None);
    let peer_histories = match case.as_str() {
        "small" => vec![history.clone(); 20],
        "huge" => vec![vec![huge]; 20],
        "majority_huge" => vec![vec![huge], vec![huge], history.clone()],
        "majority_small" => vec![history.clone(), history.clone(), vec![huge]],
        _ => panic!("unknown SEGMENT_HEADER_CASE: {case}"),
    };
    let mut addresses = Vec::new();
    let mut peers = Vec::new();
    for peer_history in peer_histories {
        let (node, address) = peer(peer_history).await;
        peers.push(node);
        addresses.push(address);
    }
    let node = connected_client(addresses).await;

    let downloader = SegmentHeaderDownloader::new(&node);
    if case.starts_with("majority_") {
        let selected = tokio::time::timeout(
            Duration::from_secs(30),
            downloader.get_last_segment_header(),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        let expected = if case == "majority_huge" { u64::MAX } else { 3 };
        assert_eq!(selected.segment_index(), SegmentIndex::new(expected));
    } else {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            downloader.get_segment_headers(&history[0]),
        )
        .await
        .expect("downloader timed out");
        if case == "small" {
            let headers = result.unwrap();
            assert_eq!(headers, history[1..]);
        } else {
            let _: Box<_> = result.expect_err("huge index must be rejected by patched downloader");
        }
    }
}

#[tokio::test]
async fn segment_headers_are_downloaded_from_another_peer_after_a_mismatching_batch() {
    let mut history = Vec::new();
    for index in 0..=3 {
        history.push(header(index, history.last().copied()));
    }
    // Whichever peer answers the first batch request returns a header that doesn't match the hash
    // of the previous segment header
    let first_batch_answered = Arc::new(AtomicBool::new(false));

    let mut addresses = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..2 {
        let history = history.clone();
        let first_batch_answered = Arc::clone(&first_batch_answered);
        let (node, address) = peer_with_handler(
            SegmentHeaderBySegmentIndexesRequestHandler::create(move |_, request| {
                let is_batch = matches!(request, SegmentHeaderRequest::SegmentIndexes { .. });
                let mut response = response(&history, request);
                if is_batch && !first_batch_answered.swap(true, Ordering::SeqCst) {
                    for segment_header in &mut response.segment_headers {
                        let SegmentHeader::V0 {
                            last_archived_block,
                            ..
                        } = segment_header;
                        last_archived_block.number += 1;
                    }
                }
                async move { Some(response) }
            }),
        )
        .await;
        peers.push(node);
        addresses.push(address);
    }
    let node = connected_client(addresses).await;

    let downloaded_segment_headers = tokio::time::timeout(
        Duration::from_secs(60),
        SegmentHeaderDownloader::new(&node).get_segment_headers(&history[0]),
    )
    .await
    .expect("downloader timed out")
    .unwrap();

    assert!(first_batch_answered.load(Ordering::SeqCst));
    assert_eq!(downloaded_segment_headers, history[1..]);
}

#[tokio::test]
async fn essential_worker_panic_ends_task_manager() {
    let mut manager =
        sc_service::TaskManager::new(tokio::runtime::Handle::current(), None).unwrap();
    manager.spawn_essential_handle().spawn_blocking(
        "regression-worker",
        Some("sync-from-dsn"),
        async { panic!("simulated downloader allocation panic") },
    );
    let error = tokio::time::timeout(Duration::from_secs(5), manager.future())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("Essential task failed"));
}
