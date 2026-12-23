//! The handshake of DTLS 1.3 (RFC 9147 section 5, RFC 9846 section 4).

pub(crate) mod codec;
pub(crate) mod extension;
pub(crate) mod key_schedule;
pub(crate) mod message;
#[cfg(test)]
pub(crate) mod rfc8448;
pub(crate) mod transcript;

/// The code point of DTLS 1.3 in `supported_versions` (RFC 9147 section 5.3).
pub(crate) const VERSION_DTLS13: u16 = 0xfefc;
