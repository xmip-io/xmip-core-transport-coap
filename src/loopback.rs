//! Both ends of one exchange on this machine (ADR-0051): a server on an
//! ephemeral local port, and a Stream sent to it as confirmable POSTs
//! of at most [`MAX_PAYLOAD`] bytes in turn, each acknowledged before the
//! next goes. The server takes them in order, a retransmitted one only once,
//! and the first shorter than [`MAX_PAYLOAD`] closes the Stream, as a last
//! block does (RFC 7959 section 2.2 marks it): a Stream that fills its last
//! POST is closed by an empty one. A node's Send Location sends one POST, so
//! the server takes it whole; until 2026-11-25 only an empty POST closed,
//! and it waited on a node for one that never came. What block-wise transfer
//! (RFC 7959) will do above this, done here so the round stays one thing.
//!
//! One message in flight is block-wise transfer with a window of one, and it
//! is the flow control that keeps a burst from overrunning the far end's
//! socket: sent non-confirmable, a mebibyte lost its tail on loopback
//! (2026-09-09), which was UDP being honest about a sender without one.

use std::net::UdpSocket;
use std::time::Duration;

use transport::ArrivalIdentity;
use transport::Configured;
use transport::Taken;
use transport::Transport;
use transport::bound::{Bound, Reading};
use transport::error::Result;
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};

use crate::{CoapTransport, MAX_PAYLOAD, message};

/// Loopback acknowledges within a millisecond; a hundred, doubled on every
/// retransmission, keeps a far end that went away inside the bound a round
/// is judged by.
const LOOPBACK_ACK: Duration = Duration::from_millis(100);

impl CoapTransport {
    /// Both ends on this machine: an ephemeral local port, the loopback
    /// timeout on the receive, a short wait for each acknowledgement.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0")
            .acknowledged_within(LOOPBACK_ACK)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Reading for CoapTransport {
    /// A bound server waiting for one Stream's POSTs. Bound before the sender
    /// fires, or the first one is gone.
    ///
    /// The POSTs in order, each answered 2.04 Changed, a retransmitted one
    /// taken once, until one shorter than [`MAX_PAYLOAD`] closes the Stream.
    fn take_one(self, socket: &UdpSocket) -> Result<Taken> {
        let mut bytes = Vec::new();
        let mut last_seen = None;
        loop {
            let request = Self::receive_one(socket)?;
            Self::respond(socket, &request, message::CHANGED, &[])?;
            let seen = Some((request.address, request.message.id));
            if last_seen == seen {
                continue;
            }
            last_seen = seen;
            bytes.extend_from_slice(&request.message.payload);
            if request.message.payload.len() < MAX_PAYLOAD {
                return Ok(Taken::new(request.origin(), bytes).observing_peer(request.address));
            }
        }
    }
}

impl Loopback for CoapTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::PEER
    }

    /// Taking and answering read nothing of the instance; a loopback one
    /// stands in for the one that bound the socket.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        Ok(Box::new(Bound::new(Self::loopback(), self.bind()?)))
    }

    /// The POSTs in turn, and an empty one where the last was full or
    /// there was none.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let near_end = Self::new("127.0.0.1:0").acknowledged_within(self.ack_timeout);
        let target = format!("coap://{address}/round-trip");
        for block in payload.chunks(MAX_PAYLOAD) {
            near_end.send(&target, block)?;
        }
        if payload.len().is_multiple_of(MAX_PAYLOAD) {
            near_end.send(&target, &[])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use transport::payload::edge_payloads;

    #[test]
    fn the_loopback_carries_a_stream_as_posts_in_turn() {
        let server = CoapTransport::loopback();
        let arrived = server.round(b"post").expect("round");
        assert_eq!(arrived.bytes, b"post");
        assert!(arrived.origin_uri.starts_with("coap://127.0.0.1:"));
        assert!(arrived.origin_uri.contains("/round-trip?code=0.02&id="));
        let long = vec![0x2a; 5000];
        assert_eq!(server.round(&long).expect("five posts").bytes, long);
        let filled = vec![0x2a; MAX_PAYLOAD * 2];
        assert_eq!(server.round(&filled).expect("closed empty").bytes, filled);
        assert_eq!(server.round(b"").expect("empty").bytes, [] as [u8; 0]);
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole() {
        let server = CoapTransport::loopback();
        assert_matches!(server.ceiling(), None);
        for (name, bytes) in edge_payloads() {
            assert_matches!(server.refuses(&bytes), None, "{name}");
            assert_eq!(server.round(&bytes).expect(name).bytes, bytes, "{name}");
        }
    }
}
