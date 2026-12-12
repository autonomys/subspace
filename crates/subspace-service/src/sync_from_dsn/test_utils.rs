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
use subspace_networking::protocols::request_response::request_response_factory::RequestHandler;
use subspace_networking::{Config, KademliaMode, Node, construct};

pub(super) fn header(index: u64, previous: Option<SegmentHeader>) -> SegmentHeader {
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

pub(super) fn response(
    history: &[SegmentHeader],
    request: SegmentHeaderRequest,
) -> SegmentHeaderResponse {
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
    SegmentHeaderResponse { segment_headers }
}

pub(super) async fn peer(history: Vec<SegmentHeader>) -> (Node, Multiaddr) {
    peer_with_handler(SegmentHeaderBySegmentIndexesRequestHandler::create(
        move |_, request| {
            let response = response(&history, request);
            async move { Some(response) }
        },
    ))
    .await
}

pub(super) async fn peer_with_handler(handler: Box<dyn RequestHandler>) -> (Node, Multiaddr) {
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

pub(super) async fn connected_client(addresses: Vec<Multiaddr>) -> Node {
    let peers_count = addresses.len();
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
            if node.connected_peers().await.unwrap().len() >= peers_count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("local DSN peers did not connect");

    node
}
