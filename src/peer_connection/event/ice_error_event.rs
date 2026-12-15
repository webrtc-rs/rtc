//! ICE error event types.
//!
//! Contains error information emitted when ICE candidate gathering fails.

use std::net::SocketAddr;

use stun::error_code::ErrorCode;

/// The W3C `errorCode` for a failure that produced no STUN error response.
const NO_STUN_RESPONSE_ERROR_CODE: u16 = 701;

/// Why gathering a candidate from a STUN or TURN server failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RTCIceCandidateErrorCause {
    /// The server URL has a scheme, transport, or combination the library does not gather from.
    UnsupportedServerUrl,
    /// The server host name did not resolve to a usable address.
    ResolveFailed,
    /// The server host name did not resolve before the deadline.
    ResolveTimedOut,
    /// The connection to the server could not be established.
    ConnectFailed,
    /// The connection to the server was not established before the deadline.
    ConnectTimedOut,
    /// The connection to the server closed before an allocation completed.
    ConnectionClosed,
    /// The server URL is `turns:` and no TLS configuration was supplied.
    TlsNotConfigured,
    /// The server's TLS certificate failed verification.
    TlsCertificateRejected,
    /// The TLS handshake with the server failed for a reason other than the certificate.
    TlsHandshakeFailed,
    /// The TLS handshake with the server did not complete before the deadline.
    TlsHandshakeTimedOut,
    /// The TURN server answered the Allocate request with this STUN error code.
    AllocationRejected(ErrorCode),
    /// The TURN server did not answer the Allocate request before the deadline.
    AllocationTimedOut,
    /// Gathering failed inside the library.
    Internal,
}

impl RTCIceCandidateErrorCause {
    /// Returns the W3C `errorCode`: the server's STUN error code for
    /// [`AllocationRejected`](Self::AllocationRejected), and 701 for every other cause.
    pub fn error_code(&self) -> u16 {
        match self {
            Self::AllocationRejected(code) => code.0,
            _ => NO_STUN_RESPONSE_ERROR_CODE,
        }
    }

    /// Returns a fixed description of the cause, used as the W3C `errorText`.
    pub fn error_text(&self) -> &'static str {
        match self {
            Self::UnsupportedServerUrl => "unsupported server url",
            Self::ResolveFailed => "server address resolution failed",
            Self::ResolveTimedOut => "server address resolution timed out",
            Self::ConnectFailed => "server connection failed",
            Self::ConnectTimedOut => "server connection timed out",
            Self::ConnectionClosed => "server connection closed",
            Self::TlsNotConfigured => "tls not configured",
            Self::TlsCertificateRejected => "tls server certificate rejected",
            Self::TlsHandshakeFailed => "tls handshake failed",
            Self::TlsHandshakeTimedOut => "tls handshake timed out",
            Self::AllocationRejected(_) => "turn allocation rejected",
            Self::AllocationTimedOut => "turn allocation timed out",
            Self::Internal => "internal error",
        }
    }
}

/// ICE candidate gathering error event.
///
/// Emitted when gathering a candidate from a STUN or TURN server fails. [`cause`](Self::cause)
/// says what went wrong; the W3C scalar fields are derived from it by [`new`](Self::new).
///
/// # Fields
///
/// - `address` - Local IP address used to reach the server, empty when unknown
/// - `port` - Local port used to reach the server, 0 when unknown
/// - `url` - STUN or TURN URL that caused the error
/// - `error_code` - The server's STUN error code for a rejected allocation, otherwise 701
/// - `error_text` - Fixed description of the cause
/// - `cause` - Typed cause of the failure
///
/// # Examples
///
/// ```
/// use rtc::peer_connection::event::{RTCIceCandidateErrorCause, RTCPeerConnectionEvent};
///
/// # fn handle_event(event: RTCPeerConnectionEvent) {
/// match event {
///     RTCPeerConnectionEvent::OnIceCandidateErrorEvent(error) => {
///         eprintln!(
///             "ICE gathering error {}: {} (URL: {})",
///             error.error_code, error.error_text, error.url
///         );
///
///         match error.cause {
///             RTCIceCandidateErrorCause::AllocationRejected(code) => {
///                 eprintln!("TURN server rejected the allocation with {}", code.0)
///             }
///             RTCIceCandidateErrorCause::TlsCertificateRejected => {
///                 eprintln!("TURN server certificate is not trusted")
///             }
///             _ => {}
///         }
///     }
///     _ => {}
/// }
/// # }
/// ```
///
/// # Specification
///
/// See [RTCPeerConnectionIceErrorEvent](https://www.w3.org/TR/webrtc/#rtcpeerconnectioniceerrorevent)
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RTCPeerConnectionIceErrorEvent {
    /// Local IP address used to reach the server.
    ///
    /// Empty when no local address is known, the W3C null.
    pub address: String,

    /// Local port used to reach the server.
    ///
    /// 0 when no local address is known, the W3C null.
    pub port: u16,

    /// STUN or TURN URL that caused the error.
    ///
    /// The URL of the server that was being contacted when the error occurred.
    pub url: String,

    /// Numeric error code.
    ///
    /// The server's STUN error code when [`cause`](Self::cause) is
    /// [`AllocationRejected`](RTCIceCandidateErrorCause::AllocationRejected), otherwise 701.
    pub error_code: u16,

    /// Fixed description of [`cause`](Self::cause).
    pub error_text: String,

    /// Typed cause of the failure.
    pub cause: RTCIceCandidateErrorCause,
}

impl RTCPeerConnectionIceErrorEvent {
    /// Builds the event for `url`, filling `address` and `port` from `local` and
    /// `error_code` and `error_text` from `cause`.
    pub fn new(url: String, local: Option<SocketAddr>, cause: RTCIceCandidateErrorCause) -> Self {
        let (address, port) = match local {
            Some(local) => (local.ip().to_string(), local.port()),
            None => (String::new(), 0),
        };
        Self {
            address,
            port,
            url,
            error_code: cause.error_code(),
            error_text: cause.error_text().to_owned(),
            cause,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stun::error_code::ErrorCode;

    #[test]
    fn a_rejected_allocation_reports_the_servers_code() {
        let cause = RTCIceCandidateErrorCause::AllocationRejected(ErrorCode(486));
        let event = RTCPeerConnectionIceErrorEvent::new("turn:h:3478".to_owned(), None, cause);
        assert_eq!(event.error_code, 486);
        assert_eq!(event.cause, cause);
    }

    #[test]
    fn every_other_cause_reports_701() {
        use RTCIceCandidateErrorCause::*;
        for cause in [
            UnsupportedServerUrl,
            ResolveFailed,
            ResolveTimedOut,
            ConnectFailed,
            ConnectTimedOut,
            ConnectionClosed,
            TlsNotConfigured,
            TlsCertificateRejected,
            TlsHandshakeFailed,
            TlsHandshakeTimedOut,
            AllocationTimedOut,
            Internal,
        ] {
            assert_eq!(cause.error_code(), 701);
            assert!(!cause.error_text().is_empty());
        }
    }

    #[test]
    fn the_local_address_fills_address_and_port() {
        let local = "192.0.2.1:5000".parse().unwrap();
        let event = RTCPeerConnectionIceErrorEvent::new(
            "turn:h:3478".to_owned(),
            Some(local),
            RTCIceCandidateErrorCause::ConnectFailed,
        );
        assert_eq!((event.address.as_str(), event.port), ("192.0.2.1", 5000));
        assert_eq!(
            event.error_text,
            RTCIceCandidateErrorCause::ConnectFailed.error_text()
        );
    }

    #[test]
    fn no_local_address_is_the_w3c_null() {
        let event = RTCPeerConnectionIceErrorEvent::new(
            "turns:h:443?transport=tcp".to_owned(),
            None,
            RTCIceCandidateErrorCause::TlsCertificateRejected,
        );
        assert_eq!((event.address.as_str(), event.port), ("", 0));
    }
}
