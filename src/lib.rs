#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads CoAP a Party sent: a length or offset that does not fit is refused, never \
                  a panic; the tests index bytes they wrote themselves"
    )
)]

//! Streams that arrive as CoAP requests. One request is one Stream, the
//! resource path kept beside it.
//!
//! CoAP is HTTP for things that run on a coin cell: the same verbs and
//! status classes, in a four-byte header over UDP on port 5683. A Receive
//! Location binds and takes what constrained devices POST or PUT to it,
//! answering each confirmable request after the whole receive cycle — 2.04
//! Changed on accepted, a 4.xx on refused, 5.03 Service Unavailable on
//! failed (`receiving.rs`) — and a non-confirmable one not at all,
//! at-most-once; a
//! Send Location POSTs a Stream to a resource and waits for the
//! acknowledgement, retransmitting the way RFC 7252 section 4.2 says.
//!
//! One message carries at most [`MAX_PAYLOAD`] bytes. Block-wise transfer,
//! RFC 7959, is the layer that splits a larger Stream, and it is not here yet:
//! a payload over the limit is refused and says so. Observe (RFC 7641) and
//! DTLS are likewise later.
//!
//! The origin URI carries what the header knew:
//! `coap://peer/sensors/1?code=0.02&id=4660`.
//!
//! ```text
//! message.rs    the four-byte header, the token, the options, the payload
//! receiving.rs  a request handed on, and its answer after the cycle
//! loopback.rs   both ends on this machine: a Stream as POSTs in turn
//! ```
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`], the acknowledgement wait it takes unless told otherwise
//! among it.

#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
mod loopback;
#[cfg(feature = "default")]
pub mod message;
#[cfg(feature = "default")]
pub mod receiving;

#[cfg(feature = "default")]
use std::net::{SocketAddr, UdpSocket};
#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
use declaration::ACK_TIMEOUT;
#[cfg(feature = "default")]
pub use message::{Kind, MAX_DATAGRAM, MAX_PAYLOAD, Message};
#[cfg(feature = "default")]
use net::{Target, ceiling};
#[cfg(feature = "default")]
use receiving::Answered;
#[cfg(feature = "default")]
use transport::error::{Result, TransportError, classify, protocol_error};
#[cfg(feature = "default")]
use transport::{Arrived, Configured, Directions, Transport, kept::Kept, sender::Sender, socket};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// `MAX_RETRANSMIT`, RFC 7252 section 4.8.
#[cfg(feature = "default")]
const MAX_RETRANSMIT: u32 = 4;

#[cfg(feature = "default")]
#[derive(Debug)]
pub struct CoapTransport {
    bind: String,
    code: u8,
    confirmable: bool,
    ack_timeout: Duration,
    receive_timeout: Option<Duration>,
    next_id: std::sync::atomic::AtomicU16,
    /// The sending socket, bound once per address family and connected per
    /// request: a Stream that travels as thousands of messages should not
    /// bind thousands of sockets.
    sender: Sender,
    /// The socket its open binds, and every receive reads.
    receiving: Kept<UdpSocket>,
    /// The answers last sent, to answer a retransmission again.
    answered: Arc<Answered>,
}

#[cfg(feature = "default")]
impl CoapTransport {
    /// Bind at `bind`; `0.0.0.0:5683` is the standard port. Sends POST,
    /// confirmable.
    #[must_use]
    pub fn new(bind: impl Into<String>) -> Self {
        Self {
            bind: bind.into(),
            code: message::POST,
            confirmable: true,
            ack_timeout: ACK_TIMEOUT,
            receive_timeout: None,
            next_id: std::sync::atomic::AtomicU16::new(1),
            sender: Sender::new(),
            receiving: Kept::new(),
            answered: Arc::default(),
        }
    }

    /// Send with `code` — PUT rather than POST, say.
    #[must_use]
    const fn with_code(mut self, code: u8) -> Self {
        self.code = code;
        self
    }

    /// Send non-confirmable: fire and forget, no acknowledgement awaited.
    #[must_use]
    const fn non_confirmable(mut self) -> Self {
        self.confirmable = false;
        self
    }

    /// Wait this long for an acknowledgement before retransmitting.
    #[must_use]
    pub const fn acknowledged_within(mut self, timeout: Duration) -> Self {
        self.ack_timeout = timeout;
        self
    }

    /// Bind and report the address actually assigned.
    ///
    /// # Errors
    /// Where the address is taken, malformed, or not permitted.
    pub fn bind(&self) -> Result<(UdpSocket, String)> {
        socket::bind_udp(&self.bind, self.receive_timeout)
    }

    /// Take one request from an already-bound socket, and where it came
    /// from. A message that is not a request is answered with Reset and
    /// skipped.
    ///
    /// # Errors
    /// Where nothing arrived in time, or what arrived is not CoAP.
    pub fn receive_one(socket: &UdpSocket) -> Result<Request> {
        let mut buffer = [0u8; MAX_DATAGRAM];
        loop {
            let (datagram, peer) = socket::receive_datagram(socket, &mut buffer)?;
            let message = message::decode(datagram)?;
            if message.is_request() {
                return Ok(Request {
                    address: peer,
                    message,
                });
            }
            let reset = Message {
                kind: Kind::Reset,
                code: 0,
                id: message.id,
                token: Vec::new(),
                options: Vec::new(),
                payload: Vec::new(),
            };
            socket
                .send_to(&message::encode(&reset)?, peer)
                .map_err(|e| classify("sending Reset", &e))?;
        }
    }

    /// Answer `request` with `code` and `payload`.
    ///
    /// # Errors
    /// Where the answer could not be sent or does not fit a datagram.
    pub fn respond(socket: &UdpSocket, request: &Request, code: u8, payload: &[u8]) -> Result<()> {
        let response = request.message.response(code, payload);
        socket
            .send_to(&message::encode(&response)?, request.address)
            .map_err(|e| classify("sending the response", &e))?;
        Ok(())
    }

    /// One request to `target`, `coap://host:5683/path`, and the response.
    /// Confirmable requests are retransmitted up to [`MAX_RETRANSMIT`] times.
    ///
    /// # Errors
    /// A payload over [`MAX_PAYLOAD`], a target that is not `coap://`, a peer
    /// that never acknowledged, or a response with an error class.
    pub fn exchange(&self, target: &str, payload: &[u8]) -> Result<Message> {
        ceiling::within(
            payload.len(),
            MAX_PAYLOAD,
            "one CoAP message carries without block-wise transfer",
        )?;
        let named = Target::under(Self::SCHEMES, target)
            .ok_or_else(|| protocol_error(format!("{target:?} is not coap://host/path")))?;
        let (address, path) = (named.authority(), named.path());
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let kind = if self.confirmable {
            Kind::Confirmable
        } else {
            Kind::NonConfirmable
        };
        let request = message::encode(&Message::request(kind, self.code, id, path, payload))?;
        self.sender.exchange(address, |socket, peer| {
            socket
                .connect(peer)
                .map_err(|e| classify("resolving the peer", &e))?;
            self.retransmitted(socket, &request, id)
        })
    }

    /// `request` sent on `socket`, connected to its peer, and its
    /// acknowledgement awaited: again at twice the wait each time it does
    /// not come, up to [`MAX_RETRANSMIT`] times.
    fn retransmitted(&self, socket: &UdpSocket, request: &[u8], id: u16) -> Result<Message> {
        let mut timeout = self.ack_timeout;
        let mut buffer = [0u8; MAX_DATAGRAM];
        for attempt in 0..=MAX_RETRANSMIT {
            socket
                .send(request)
                .map_err(|e| classify("sending the request", &e))?;
            if !self.confirmable {
                return Ok(Message::request(Kind::NonConfirmable, 0, id, "", &[]));
            }
            socket
                .set_read_timeout(Some(timeout))
                .map_err(|e| classify("setting the acknowledgement timeout", &e))?;
            match socket.recv(&mut buffer) {
                Ok(read) => {
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "recv reads at most the buffer's length"
                    )]
                    let response = message::decode(&buffer[..read])?;
                    if response.id != id {
                        continue;
                    }
                    // 4.xx, class 4 in the top three bits, refuses the
                    // request; 5.xx and over are the server's, and the same
                    // request may go through when sent again.
                    let said = || format!("the peer answered {}", response.code_text());
                    match response.code {
                        0x80..=0x9f => return Err(protocol_error(said())),
                        0xa0.. => return Err(TransportError::retryable(said())),
                        _ => {}
                    }
                    return Ok(response);
                }
                // The wait doubles each time, and stays at the longest a
                // Duration holds where a configured wait's double would not fit.
                Err(error) if attempt < MAX_RETRANSMIT && is_timeout(&error) => {
                    timeout = timeout.saturating_mul(2);
                }
                Err(error) => return Err(classify("awaiting the acknowledgement", &error)),
            }
        }
        Err(TransportError::retryable(
            "the peer did not acknowledge after every retransmission",
        ))
    }
}

#[cfg(feature = "default")]
fn is_timeout(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// One request as it arrived, and who sent it.
#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct Request {
    /// The socket the request came from, as the gates read it and the
    /// origin names it.
    pub address: SocketAddr,
    pub message: Message,
}

#[cfg(feature = "default")]
impl Request {
    /// Where the Stream this request carries came from, from the header.
    #[must_use]
    pub fn origin(&self) -> String {
        format!(
            "coap://{}/{}?code={}&id={}",
            self.address,
            self.message.uri_path(),
            self.message.code_text(),
            self.message.id
        )
    }
}

#[cfg(feature = "default")]
impl Transport for CoapTransport {
    fn name(&self) -> &'static str {
        "coap"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Unordered(
            "each request is its own, answered to its own sender by its message id",
        )
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("a read of the socket waits for a request")
    }

    fn listens_over(&self) -> transport::Carrier {
        transport::Carrier::Udp
    }

    /// One request, from the socket its open bound and kept. A
    /// confirmable one is answered after the cycle — 2.04 Changed on
    /// accepted, a 4.xx on refused, 5.03 Service Unavailable on failed; a
    /// non-confirmable one is at-most-once ([`receiving::AT_MOST_ONCE`]).
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        let socket = self.receiving.listener()?;
        Ok(vec![self.arrival(socket)?])
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one CoAP request carries the whole body in one datagram")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("one CoAP request carries the whole body in one datagram")
    }

    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        self.exchange(target, bytes).map(|_| ())
    }
}

#[cfg(feature = "default")]
impl Configured for CoapTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// The whole address: a send reads the resource it POSTs to from a
    /// `coap://host/path` target ([`CoapTransport::exchange`]), so a Send
    /// Location sends where its address says; a Receive Location binds the
    /// address in its own terms.
    fn own_target(address: &str) -> &str {
        address
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.receive_timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        let mut transport = Self::new(address);
        if settings.optional_text("method") == Some("PUT") {
            transport = transport.with_code(message::PUT);
        }
        if settings.optional_boolean("confirmable") == Some(false) {
            transport = transport.non_confirmable();
        }
        if let Some(timeout) = settings.optional_duration("ack_timeout") {
            transport = transport.acknowledged_within(timeout);
        }
        Ok(transport)
    }

    /// The socket every receive takes from, bound where a Receive Location
    /// listens.
    fn listening(&self) -> Result<Option<&str>> {
        self.receiving.listening(|| self.bind())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcore::settings::{Applies, Given, given};

    #[test]
    fn coap_declares_its_settings_and_reads_through_them() {
        CoapTransport::SETTINGS.assert_sound();
        let settings = [
            given("method", "PUT"),
            ("confirmable".to_string(), Given::Boolean(false)),
        ];
        let sending = CoapTransport::open("0.0.0.0:0", Applies::Send, &settings).expect("send");
        assert_eq!(sending.code, message::PUT);
        assert!(!sending.confirmable);
        assert_eq!(sending.ack_timeout, ACK_TIMEOUT);
        let settings = [given("timeout", "3s")];
        let receiving =
            CoapTransport::open("0.0.0.0:5683", Applies::Receive, &settings).expect("receive");
        assert_eq!(receiving.receive_timeout, Some(Duration::from_secs(3)));
        assert_eq!(receiving.code, message::POST);
        assert_eq!(
            receiving.listens_over(),
            transport::Carrier::Udp,
            "CoAP over UDP"
        );
        let settings = [given("method", "PATCH")];
        let Err(refused) = CoapTransport::open("0.0.0.0:0", Applies::Send, &settings) else {
            panic!("PATCH is not a choice");
        };
        assert!(
            refused.message.contains("\"method\""),
            "{}",
            refused.message
        );
    }

    /// A Send Location as a node builds it, from its address, sends where
    /// the node sends it, its own target the whole `coap://` address, and
    /// its far end takes its one POST whole (the owner, 2026-11-25: *just do
    /// your best for now*). Until 2026-11-25 its target was the address
    /// without its scheme, which a send refused, and the far end waited for
    /// an empty POST no node sends.
    #[test]
    fn a_send_location_sends_where_its_address_says() {
        use transport::loopback::Loopback;
        let far = CoapTransport::loopback().far_end().expect("a far end");
        let address = format!("coap://{}/orders", far.address());
        let sending = CoapTransport::open(&address, Applies::Send, &[]).expect("sending");
        let taking = std::thread::spawn(move || far.take_one());

        let sent = sending.send(CoapTransport::own_target(&address), b"order");

        let taken = taking.join().expect("the far end");
        sent.expect("sent where its address says");
        let taken = taken.expect("taken");
        assert_eq!(taken.bytes, b"order");
        assert!(taken.origin_uri.contains("/orders?code=0.02"), "{taken:?}");
    }

    #[test]
    fn a_post_is_taken_and_acknowledged() {
        let far_end = CoapTransport::new("127.0.0.1:0").timing_out_after(Duration::from_secs(2));
        let (socket, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            CoapTransport::new("127.0.0.1:0")
                .acknowledged_within(Duration::from_millis(500))
                .exchange(&format!("coap://{address}/sensors/1"), b"21.5")
        });
        let request = CoapTransport::receive_one(&socket).expect("receiving");
        assert_eq!(request.message.payload, b"21.5");
        assert_eq!(request.message.uri_path().to_string(), "sensors/1");
        CoapTransport::respond(&socket, &request, message::CREATED, b"ok").expect("responding");
        let response = sender.join().expect("thread").expect("exchange");
        assert_eq!(response.code_text().to_string(), "2.01");
        assert_eq!(response.payload, b"ok");
        assert!(request.origin().contains("/sensors/1?code=0.02&id="));
    }

    #[test]
    fn a_refused_request_is_answered_4_xx_a_failed_one_5_03_and_an_accepted_one_2_04() {
        let receiver = CoapTransport::loopback();
        receiver.receiving.bound(|| receiver.bind()).expect("bound");
        let target = format!(
            "coap://{}/sensors/1",
            receiver.receiving.address().expect("at")
        );
        let device = std::thread::spawn(move || {
            let near =
                CoapTransport::new("127.0.0.1:0").acknowledged_within(transport::LOOPBACK_TIMEOUT);
            [0; 5].map(|_| near.send(&target, b"21.5"))
        });
        for why in [
            transport::Refusal::Unidentified,
            transport::Refusal::Forbidden,
            transport::Refusal::Unacceptable,
        ] {
            let mut refused = receiver.receive().expect("refused");
            assert!(refused[0].defers(), "a confirmable request waits");
            refused.remove(0).refused(why).expect("answered 4.xx");
        }
        let mut failed = receiver.receive().expect("the fourth");
        failed.remove(0).failed().expect("answered 5.03");
        let mut accepted = receiver.receive().expect("sent again");
        assert_eq!(accepted.remove(0).taken().expect("2.04").bytes, b"21.5");
        let [unidentified, forbidden, unacceptable, failed, accepted] =
            device.join().expect("thread");
        for (refused, code) in [
            (unidentified, "4.01"),
            (forbidden, "4.03"),
            (unacceptable, "4.00"),
        ] {
            let error = refused.expect_err(code);
            assert!(!error.retryable && error.message.contains(code), "{error}");
        }
        let error = failed.expect_err("5.03");
        assert!(error.retryable && error.message.contains("5.03"), "{error}");
        accepted.expect("2.04");
    }

    #[test]
    fn a_retransmission_of_an_answered_request_is_answered_again_not_taken() {
        let receiver = CoapTransport::loopback();
        receiver.receiving.bound(|| receiver.bind()).expect("bound");
        let address = receiver.receiving.address().expect("at").to_string();
        let device = UdpSocket::bind("127.0.0.1:0").expect("device");
        device
            .set_read_timeout(Some(transport::LOOPBACK_TIMEOUT))
            .expect("timeout");
        let request = Message::request(Kind::Confirmable, message::POST, 9, "r", b"once");
        let request = message::encode(&request).expect("encoded");
        device.send_to(&request, &address).expect("sent");
        let mut arrived = receiver.receive().expect("taken");
        // Retransmitted before the verdict: it waits in the socket.
        device.send_to(&request, &address).expect("again");
        assert_eq!(arrived.remove(0).taken().expect("accepted").bytes, b"once");
        device
            .send_to(b"\x50\x02\x00\x0a", &address)
            .expect("a NON");
        let next = receiver.receive().expect("the NON, not the retransmission");
        let mut answers = [0u8; 64];
        for _ in 0..2 {
            let read = device.recv(&mut answers).expect("answered");
            let answer = message::decode(&answers[..read]).expect("CoAP");
            assert_eq!(
                (answer.id, answer.code_text().to_string()),
                (9, "2.04".to_string())
            );
        }
        assert!(
            !next[0].defers(),
            "a non-confirmable request is at-most-once"
        );
        assert_eq!(next[0].origin_uri.rsplit('=').next(), Some("10"));
    }

    #[test]
    fn an_unanswered_request_is_retransmitted_then_retryable() {
        let far_end = CoapTransport::new("127.0.0.1:0").timing_out_after(Duration::from_secs(2));
        let (socket, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            CoapTransport::new("127.0.0.1:0")
                .acknowledged_within(Duration::from_millis(20))
                .exchange(&format!("coap://{address}/quiet"), b"x")
        });
        let mut ids = Vec::new();
        for _ in 0..=MAX_RETRANSMIT {
            ids.push(
                CoapTransport::receive_one(&socket)
                    .expect("attempt")
                    .message
                    .id,
            );
        }
        assert!(ids.iter().all(|id| *id == ids[0]), "the same message id");
        let error = sender.join().expect("thread").expect_err("unacknowledged");
        assert!(error.retryable);
    }

    #[test]
    fn an_error_class_and_an_oversize_payload_are_permanent() {
        let far_end = CoapTransport::new("127.0.0.1:0").timing_out_after(Duration::from_secs(2));
        let (socket, address) = far_end.bind().expect("binding");
        let sender = std::thread::spawn(move || {
            CoapTransport::new("127.0.0.1:0").exchange(&format!("coap://{address}/x"), b"bad")
        });
        let request = CoapTransport::receive_one(&socket).expect("receiving");
        CoapTransport::respond(&socket, &request, message::BAD_REQUEST, &[]).expect("responding");
        let error = sender.join().expect("thread").expect_err("4.00");
        assert!(!error.retryable);
        assert!(error.message.contains("4.00"));
        let too_big = CoapTransport::new("127.0.0.1:0")
            .send("coap://127.0.0.1:1/x", &[0; MAX_PAYLOAD + 1])
            .expect_err("too big");
        assert!(!too_big.retryable);
        // A claim is a trait object without Debug, so its absence is asked.
        assert!(far_end.claims().is_none());
    }

    #[test]
    fn every_receive_reads_the_socket_the_first_bound() {
        let receiver = CoapTransport::loopback();
        receiver.receiving.bound(|| receiver.bind()).expect("bound");
        let address = receiver.receiving.address().expect("address");
        transport::kept::held_across_receives(&receiver, address, 5, |at, payload| {
            CoapTransport::loopback().send(&format!("coap://{at}/kept"), payload)
        });
    }

    #[test]
    fn a_non_confirmable_send_does_not_wait() {
        let far_end = CoapTransport::new("127.0.0.1:0").timing_out_after(Duration::from_secs(2));
        let (socket, address) = far_end.bind().expect("binding");
        CoapTransport::new("127.0.0.1:0")
            .non_confirmable()
            .send(&format!("coap://{address}/fire"), b"forget")
            .expect("sending");
        let request = CoapTransport::receive_one(&socket).expect("receiving");
        assert_eq!(request.message.kind, Kind::NonConfirmable);
        assert_eq!(request.message.payload, b"forget");
    }
}
