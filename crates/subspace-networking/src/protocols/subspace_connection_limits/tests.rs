use crate::protocols::subspace_connection_limits::Behaviour;
use libp2p::connection_limits::ConnectionLimits;
use libp2p::swarm::{ConnectionId, NetworkBehaviour};
use libp2p::{Multiaddr, PeerId};
use std::iter;

const LOCAL_ADDR: &str = "/ip4/127.0.0.1/tcp/30000";

fn remote_addr(last_octet: u8) -> Multiaddr {
    format!("/ip4/10.0.0.{last_octet}/tcp/40000")
        .parse()
        .unwrap()
}

fn pending(behaviour: &mut Behaviour, id: usize, remote_addr: &Multiaddr) -> bool {
    behaviour
        .handle_pending_inbound_connection(
            ConnectionId::new_unchecked(id),
            &LOCAL_ADDR.parse().unwrap(),
            remote_addr,
        )
        .is_ok()
}

fn established(behaviour: &mut Behaviour, id: usize, peer: PeerId, remote_addr: &Multiaddr) {
    behaviour
        .handle_established_inbound_connection(
            ConnectionId::new_unchecked(id),
            peer,
            &LOCAL_ADDR.parse().unwrap(),
            remote_addr,
        )
        .unwrap();
}

#[test]
fn allow_listed_peer_releases_pending_slots() {
    let mut behaviour =
        Behaviour::new(ConnectionLimits::default().with_max_pending_incoming(Some(1)));
    let peer = PeerId::random();
    // Peer's IP address is unknown, so the pending connection is counted towards limits
    behaviour.add_to_incoming_allow_list(peer, iter::empty(), 1);

    assert!(pending(&mut behaviour, 1, &remote_addr(1)));
    established(&mut behaviour, 1, peer, &remote_addr(1));

    assert!(pending(&mut behaviour, 2, &remote_addr(1)));
}
