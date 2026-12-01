use crate::sync_from_dsn::segment_header_downloader::SegmentHeaderDownloader;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subspace_core_primitives::segments::{
    ArchivedBlockProgress, LastArchivedBlock, SegmentCommitment, SegmentHeader, SegmentIndex,
};
use subspace_networking::libp2p::Multiaddr;
use subspace_networking::libp2p::kad::Mode;
use subspace_networking::libp2p::multiaddr::Protocol;
use subspace_networking::protocols::request_response::handlers::segment_header::{
    SegmentHeaderBySegmentIndexesRequestHandler, SegmentHeaderRequest, SegmentHeaderResponse,
};
use subspace_networking::{Config, KademliaMode, Node, construct};

fn header(index: u64, previous: Option<SegmentHeader>) -> SegmentHeader {
    SegmentHeader::V0 {
        segment_index: SegmentIndex::new(index),
        segment_commitment: SegmentCommitment::default(),
        prev_segment_header_hash: previous.map(|header| header.hash()).unwrap_or_default(),
        last_archived_block: LastArchivedBlock {
            number: index as u32,
            archived_progress: ArchivedBlockProgress::Complete,
        },
    }
}

async fn peer(history: Vec<SegmentHeader>) -> (Node, Multiaddr) {
    let handler = SegmentHeaderBySegmentIndexesRequestHandler::create(move |_, request| {
        let history = history.clone();
        async move {
            let segment_headers = match request {
                SegmentHeaderRequest::LastSegmentHeaders { limit } => {
                    let mut headers = history
                        .iter()
                        .rev()
                        .take(limit as usize)
                        .copied()
                        .collect::<Vec<_>>();
                    headers.reverse();
                    headers
                }
                SegmentHeaderRequest::SegmentIndexes { segment_indexes } => segment_indexes
                    .iter()
                    .filter_map(|index| {
                        history
                            .iter()
                            .find(|header| header.segment_index() == *index)
                    })
                    .copied()
                    .collect(),
            };
            Some(SegmentHeaderResponse { segment_headers })
        }
    });
    let config = Config {
        listen_on: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        allow_non_global_addresses_in_dht: true,
        kademlia_mode: KademliaMode::Static(Mode::Server),
        request_response_protocols: vec![handler],
        ..Config::default()
    };
    let (node, mut runner) = construct(config).unwrap();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let listener = node.on_new_listener(Arc::new({
        let sender = Mutex::new(Some(sender));
        move |address| {
            if matches!(address.iter().next(), Some(Protocol::Ip4(_)))
                && let Some(sender) = sender.lock().unwrap().take()
            {
                let _ = sender.send(address.clone());
            }
        }
    }));
    tokio::spawn(async move { runner.run().await });
    let address = receiver.await.unwrap().with(Protocol::P2p(node.id()));
    drop(listener);
    (node, address)
}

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
    let config = Config {
        allow_non_global_addresses_in_dht: true,
        reserved_peers: addresses.clone(),
        bootstrap_addresses: addresses,
        request_response_protocols: vec![SegmentHeaderBySegmentIndexesRequestHandler::create(
            |_, _| async { None },
        )],
        ..Config::default()
    };
    let (node, mut runner) = construct(config).unwrap();
    tokio::spawn(async move { runner.run().await });
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if node.connected_peers().await.unwrap().len() >= peers.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("local DSN peers did not connect");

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
