# xmip-core-transport-coap

The Constrained Application Protocol (CoAP, RFC 7252) over the User Datagram Protocol (UDP): one request is one Stream, the resource path beside it. A Receive Location binds a socket, `0.0.0.0:5683` the standard port, and takes what devices POST or PUT to it; a Send Location sends a Stream to a resource, confirmable requests acknowledged and retransmitted as RFC 7252 says. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Send Location's target is its whole address, `coap://host:port/path`, which a send reads the resource from (`Configured::own_target`). Its request and the answer go through one socket per address family, bound on the first send and kept (`transport::sender::Sender`), whatever came late read off before the next request, so an IPv6 target is reached too. A Receive Location's open binds its socket and keeps it (`transport::kept::Kept`).

One message carries 1024 bytes of payload at most (`MAX_PAYLOAD`); a larger Stream is refused before the wire, saying so. The origin URI carries what the header knew, `coap://peer/sensors/1?code=0.02&id=4660`.

The loopback's server takes POSTs until one shorter than a full message closes the Stream, as a last block does; the near end follows a full last POST with an empty one.

## Acknowledgement

A confirmable request is answered after the whole receive cycle, piggybacked on its acknowledgement (`src/receiving.rs`):

- **Accepted**: 2.04 Changed.
- **Refused**: a 4.xx, the client error RFC 7252 section 5.9.2 says is not repeated unchanged. 4.01 Unauthorized for a sender not identified, 4.03 Forbidden for one not permitted, 4.00 Bad Request for content refused.
- **Failed**: 5.03 Service Unavailable (section 5.9.3.4), which tells the device to send it again.

A send of this transport answered 5.xx fails as retryable, 4.xx as permanent. Until the answer goes the device retransmits as section 4.2 says; a retransmission of a request already answered is answered again from the answers last sent and not taken twice (section 4.5), and one whose answer never went is a request again. A non-confirmable request expects no answer, so acceptance is at most once there. Each request arrives whole.

## Security

- **The wire.** In the clear, both ways: UDP datagrams. A `coaps://` address is not taken.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** Datagram Transport Layer Security (DTLS), CoAP's security binding (RFC 7252 section 9; open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `coap`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). RFC 7252's `ACK_TIMEOUT`, the acknowledgement wait a Location takes unless told otherwise, is declared there, and the code takes it from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `method` | send | optional, POST | the request method, POST or PUT |
| `confirmable` | send | optional, true | confirmable requests, retransmitted until acknowledged |
| `ack_timeout` | send | 2 s | the first acknowledgement's wait, doubled on each retransmission |
| `timeout` | receive | optional | a receive's wait for a request, unbounded by default |

## Not built yet

- Block-wise transfer (RFC 7959), which would carry a Stream over one message's payload.
- Observe (RFC 7641).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
