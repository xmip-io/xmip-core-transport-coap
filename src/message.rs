//! RFC 7252 section 3: the four-byte header, the token, the options with
//! their delta encoding, the payload marker, and the payload.

use std::fmt;

use net::ceiling;
use transport::error::{Result, fitting, protocol_error};

/// The largest datagram a CoAP endpoint must take, RFC 7252 section 4.6.
pub const MAX_DATAGRAM: usize = 1152;
/// The most payload one message carries without block-wise transfer.
pub const MAX_PAYLOAD: usize = 1024;

const URI_PATH: u16 = 11;
#[cfg(test)]
const CONTENT_FORMAT: u16 = 12;
#[cfg(test)]
const URI_QUERY: u16 = 15;

pub const GET: u8 = 0x01;
pub const POST: u8 = 0x02;
pub const PUT: u8 = 0x03;
/// 2.01 Created.
pub const CREATED: u8 = 0x41;
/// 2.04 Changed.
pub const CHANGED: u8 = 0x44;
/// 2.05 Content.
pub const CONTENT: u8 = 0x45;
/// 4.00 Bad Request: the content refused, not to be sent again unchanged
/// (RFC 7252 section 5.9.2.1).
pub const BAD_REQUEST: u8 = 0x80;
/// 4.01 Unauthorized: the sender not identified (RFC 7252 section 5.9.2.2).
pub const UNAUTHORIZED: u8 = 0x81;
/// 4.03 Forbidden: the sender not permitted (RFC 7252 section 5.9.2.4).
pub const FORBIDDEN: u8 = 0x83;
/// 5.03 Service Unavailable: not now, send it again.
pub const SERVICE_UNAVAILABLE: u8 = 0xA3;

/// The message type, two bits of the first byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Confirmable,
    NonConfirmable,
    Acknowledgement,
    Reset,
}

/// One CoAP message, split.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    /// `c.dd` packed as three bits of class and five of detail.
    pub code: u8,
    pub id: u16,
    pub token: Vec<u8>,
    /// Option number and value, in the order they are sent.
    pub options: Vec<(u16, Vec<u8>)>,
    pub payload: Vec<u8>,
}

impl Message {
    /// A request for `path` carrying `payload`.
    #[must_use]
    pub fn request(kind: Kind, code: u8, id: u16, path: &str, payload: &[u8]) -> Self {
        let options = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(|segment| (URI_PATH, segment.as_bytes().to_vec()))
            .collect();
        Self {
            kind,
            code,
            id,
            token: id.to_be_bytes().to_vec(),
            options,
            payload: payload.to_vec(),
        }
    }

    /// The answer to `self`: piggybacked on the ACK when confirmable, a
    /// non-confirmable message otherwise, under the same token.
    #[must_use]
    pub fn response(&self, code: u8, payload: &[u8]) -> Self {
        Self {
            kind: match self.kind {
                Kind::Confirmable => Kind::Acknowledgement,
                _ => Kind::NonConfirmable,
            },
            code,
            id: self.id,
            token: self.token.clone(),
            options: Vec::new(),
            payload: payload.to_vec(),
        }
    }

    /// The Uri-Path options joined: `sensors/1`, written where it is shown
    /// rather than into a string of its own.
    #[must_use]
    pub const fn uri_path(&self) -> impl fmt::Display {
        UriPath(self.options.as_slice())
    }

    /// The code as it is written: `2.04`, written where it is shown.
    #[must_use]
    pub const fn code_text(&self) -> impl fmt::Display {
        CodeText(self.code)
    }

    /// Whether the code is a request, class 0.
    #[must_use]
    pub const fn is_request(&self) -> bool {
        self.code >> 5 == 0 && self.code != 0
    }
}

/// [`Message::uri_path`]: the options, their Uri-Path segments written
/// into the text that shows them.
struct UriPath<'a>(&'a [(u16, Vec<u8>)]);

impl fmt::Display for UriPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let segments = self.0.iter().filter(|(number, _)| *number == URI_PATH);
        for (index, (_, value)) in segments.enumerate() {
            if index > 0 {
                f.write_str("/")?;
            }
            f.write_str(&String::from_utf8_lossy(value))?;
        }
        Ok(())
    }
}

/// [`Message::code_text`]: the code, written as its class and detail.
struct CodeText(u8);

impl fmt::Display for CodeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.0 >> 5, self.0 & 0x1f)
    }
}

/// Encode `message` as a datagram.
///
/// # Errors
/// A token over eight bytes, or a message over [`MAX_DATAGRAM`].
pub fn encode(message: &Message) -> Result<Vec<u8>> {
    let token_length = u8::try_from(message.token.len())
        .ok()
        .filter(|length| *length <= 8)
        .ok_or_else(|| protocol_error("a token over eight bytes"))?;
    // Version 1 in the top two bits, the type in the next two.
    let kind = match message.kind {
        Kind::Confirmable => 0x40,
        Kind::NonConfirmable => 0x50,
        Kind::Acknowledgement => 0x60,
        Kind::Reset => 0x70,
    };
    let mut out = vec![kind | token_length, message.code];
    out.extend_from_slice(&message.id.to_be_bytes());
    out.extend_from_slice(&message.token);
    let mut options: Vec<&(u16, Vec<u8>)> = message.options.iter().collect();
    options.sort_by_key(|(number, _)| *number);
    let mut last = 0u16;
    for (number, value) in options {
        // Sorted, so the number is never below the last: the distance is the
        // delta.
        let delta = number.abs_diff(last);
        last = *number;
        let (delta_nibble, delta_extra) = extend(delta);
        let length = fitting(value.len(), "an option value over what CoAP can frame")?;
        let (length_nibble, length_extra) = extend(length);
        out.push((delta_nibble << 4) | length_nibble);
        out.extend_from_slice(&delta_extra);
        out.extend_from_slice(&length_extra);
        out.extend_from_slice(value);
    }
    if !message.payload.is_empty() {
        out.push(0xff);
        out.extend_from_slice(&message.payload);
    }
    ceiling::within(out.len(), MAX_DATAGRAM, "one CoAP datagram carries")?;
    Ok(out)
}

/// The nibble and the extension bytes for one delta or length.
fn extend(value: u16) -> (u8, Vec<u8>) {
    if let Ok(nibble @ 0..=12) = u8::try_from(value) {
        return (nibble, Vec::new());
    }
    // Thirteen and over from here: one extension byte for up to 268, else
    // two for what is over 269.
    match value.checked_sub(13).map(u8::try_from) {
        Some(Ok(byte)) => (13, vec![byte]),
        _ => (14, value.saturating_sub(269).to_be_bytes().to_vec()),
    }
}

/// Decode one datagram.
///
/// # Errors
/// Not CoAP version 1, a token longer than the datagram, an option that
/// runs past the end, or a reserved nibble.
pub fn decode(datagram: &[u8]) -> Result<Message> {
    let not_coap = || protocol_error("a datagram that is not CoAP version 1");
    let (&[first, code, id_high, id_low], rest) =
        datagram.split_first_chunk::<4>().ok_or_else(not_coap)?;
    if first & 0xc0 != 0x40 {
        return Err(not_coap());
    }
    let kind = match first & 0x30 {
        0x00 => Kind::Confirmable,
        0x10 => Kind::NonConfirmable,
        0x20 => Kind::Acknowledgement,
        _ => Kind::Reset,
    };
    let token_length = usize::from(first & 0x0f);
    if token_length > 8 {
        return Err(protocol_error("a token length over eight"));
    }
    let (token, mut rest) = rest
        .split_at_checked(token_length)
        .ok_or_else(|| protocol_error("a token longer than the datagram"))?;
    let mut options = Vec::new();
    let mut last = 0u16;
    let payload = loop {
        let Some((&byte, after)) = rest.split_first() else {
            break rest;
        };
        if byte == 0xff {
            if after.is_empty() {
                return Err(protocol_error("a payload marker with no payload"));
            }
            break after;
        }
        rest = after;
        let delta = extended(&mut rest, byte >> 4)?;
        let length = usize::from(extended(&mut rest, byte & 0x0f)?);
        last = last
            .checked_add(delta)
            .ok_or_else(|| protocol_error("an option number over what CoAP has"))?;
        let (value, after) = rest
            .split_at_checked(length)
            .ok_or_else(|| protocol_error("an option that runs past the datagram"))?;
        options.push((last, value.to_vec()));
        rest = after;
    };
    Ok(Message {
        kind,
        code,
        id: u16::from_be_bytes([id_high, id_low]),
        token: token.to_vec(),
        options,
        payload: payload.to_vec(),
    })
}

/// The delta or length `nibble` says, taking its extension bytes off the
/// front of `rest`.
fn extended(rest: &mut &[u8], nibble: u8) -> Result<u16> {
    let past = || protocol_error("an option extension past the datagram");
    let over = || protocol_error("an option extension over what CoAP has");
    match nibble {
        0..=12 => Ok(u16::from(nibble)),
        13 => {
            let (&byte, after) = rest.split_first().ok_or_else(past)?;
            *rest = after;
            u16::from(byte).checked_add(13).ok_or_else(over)
        }
        14 => {
            let (bytes, after) = rest.split_first_chunk::<2>().ok_or_else(past)?;
            *rest = after;
            u16::from_be_bytes(*bytes).checked_add(269).ok_or_else(over)
        }
        _ => Err(protocol_error("the reserved option nibble 15")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[test]
    fn a_request_round_trips_with_its_options_in_order() {
        let mut request = Message::request(Kind::Confirmable, POST, 0x1234, "/sensors/1/", b"21.5");
        request.options.push((CONTENT_FORMAT, vec![0]));
        request.options.push((URI_QUERY, b"unit=c".to_vec()));
        request.options.push((2000, vec![0x2a; 300]));
        let bytes = encode(&request).expect("encode");
        assert_eq!(&bytes[..4], &[0x42, POST, 0x12, 0x34]);
        let back = decode(&bytes).expect("decode");
        assert_eq!(back.uri_path().to_string(), "sensors/1");
        assert_eq!(back.payload, b"21.5");
        assert_eq!(back.token, [0x12, 0x34]);
        assert_eq!(back.options.len(), 5);
        assert_eq!(back.options[4].0, 2000);
        assert_eq!(back.options[4].1.len(), 300);
        assert!(back.is_request());
        let response = back.response(CHANGED, b"");
        assert_eq!(response.kind, Kind::Acknowledgement);
        assert_eq!(response.code_text().to_string(), "2.04");
        assert!(!response.is_request());
        let bytes = encode(&response).expect("encode");
        assert_eq!(decode(&bytes).expect("decode"), response);
        for kind in [Kind::NonConfirmable, Kind::Reset] {
            let mut message = Message::request(kind, GET, 7, "", b"");
            message.code = 0;
            let bytes = encode(&message).expect("encode");
            assert_eq!(decode(&bytes).expect("decode"), message, "{kind:?}");
        }
    }

    #[test]
    fn an_option_length_takes_the_extension_its_size_asks() {
        for (length, header) in [
            (12, 0xbc),
            (13, 0xbd),
            (268, 0xbd),
            (269, 0xbe),
            (1000, 0xbe),
        ] {
            let mut message = Message::request(Kind::Confirmable, PUT, 1, "", b"");
            message.options.push((URI_PATH, vec![b'x'; length]));
            let bytes = encode(&message).expect("encode");
            assert_eq!(bytes[6], header, "{length}");
            assert_eq!(decode(&bytes).expect("decode"), message, "{length}");
        }
    }

    #[test]
    fn what_is_not_coap_is_refused() {
        assert_matches!(decode(&[0x40, 0x01, 0]), Err(_), "shorter than a header");
        assert_matches!(decode(&[0x00, 0x01, 0, 0]), Err(_), "version 0");
        assert_matches!(decode(&[0x49, 0x01, 0, 0]), Err(_), "token length 9");
        assert_matches!(decode(&[0x42, 0x01, 0, 0, 1]), Err(_), "short token");
        assert_matches!(decode(&[0x40, 0x01, 0, 0, 0xf0]), Err(_), "nibble 15");
        assert_matches!(decode(&[0x40, 0x01, 0, 0, 0xd0]), Err(_), "no extension");
        assert_matches!(
            decode(&[0x40, 0x01, 0, 0, 0xe0, 1]),
            Err(_),
            "half an extension"
        );
        assert_matches!(decode(&[0x40, 0x01, 0, 0, 0x12, b'a']), Err(_), "past");
        assert_matches!(decode(&[0x40, 0x01, 0, 0, 0xff]), Err(_), "empty payload");
        let big = Message::request(Kind::Confirmable, POST, 1, "p", &[0; 1200]);
        assert_matches!(encode(&big), Err(_), "over the datagram");
    }
}
