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
    /// The TURN server answered the Allocate request with this STUN error code, 300 to 699.
    AllocationRejected(ErrorCode),
    /// The TURN server did not answer the Allocate request before the deadline.
    AllocationTimedOut,
    /// Gathering failed inside the library.
    Internal,
}

impl RTCIceCandidateErrorCause {
    /// Every cause reported with [`NO_STUN_RESPONSE_ERROR_CODE`], told apart by its text.
    const WITHOUT_STUN_RESPONSE: [Self; 12] = [
        Self::UnsupportedServerUrl,
        Self::ResolveFailed,
        Self::ResolveTimedOut,
        Self::ConnectFailed,
        Self::ConnectTimedOut,
        Self::ConnectionClosed,
        Self::TlsNotConfigured,
        Self::TlsCertificateRejected,
        Self::TlsHandshakeFailed,
        Self::TlsHandshakeTimedOut,
        Self::AllocationTimedOut,
        Self::Internal,
    ];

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
/// Emitted when gathering a candidate from a STUN or TURN server fails. The fields are the W3C
/// attributes; an event built with [`new`](Self::new) from a typed
/// [`RTCIceCandidateErrorCause`] gives that cause back from [`cause`](Self::cause).
///
/// # Fields
///
/// - `address` - Local IP address used to reach the server, empty when unknown
/// - `port` - Local port used to reach the server, 0 when unknown
/// - `url` - STUN or TURN URL that caused the error
/// - `error_code` - The server's STUN error code for a rejected allocation, otherwise 701
/// - `error_text` - Fixed description of the cause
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
///         match error.cause() {
///             Some(RTCIceCandidateErrorCause::AllocationRejected(code)) => {
///                 eprintln!("TURN server rejected the allocation with {}", code.0)
///             }
///             Some(RTCIceCandidateErrorCause::TlsCertificateRejected) => {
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
#[derive(Default, Clone, Debug)]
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

    /// The server's STUN reason text, or, when no STUN error response was received, a fixed
    /// description of the cause.
    ///
    /// [`new`](Self::new) sets the fixed description of every cause; an I/O layer may replace it
    /// with the server's reason phrase for a rejected allocation, which keeps
    /// [`cause`](Self::cause).
    pub error_text: String,
}

impl RTCPeerConnectionIceErrorEvent {
    /// Builds the event for `url`, filling `address` and `port` from `local` and
    /// `error_code` and `error_text` from `cause`.
    ///
    /// `local` is the local address used to reach the server. Pass it only if a local candidate
    /// already exposes that address, and `None` otherwise: W3C sets `address` and `port` to null
    /// when the address is not already exposed. W3C fires this event once per server URL while
    /// gathering, so an I/O layer reports each failing server once.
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
        }
    }

    /// Returns the typed cause of the failure, read from `error_code` and `error_text`.
    ///
    /// A STUN error code (300 to 699) is
    /// [`AllocationRejected`](RTCIceCandidateErrorCause::AllocationRejected) with that code,
    /// whatever the text. Code 701 is the cause whose
    /// [`error_text`](RTCIceCandidateErrorCause::error_text) the event carries, as
    /// [`new`](Self::new) sets it. Any other event, such as one built with other values or with
    /// `Default`, has no typed cause and returns `None`.
    pub fn cause(&self) -> Option<RTCIceCandidateErrorCause> {
        if self.error_code != NO_STUN_RESPONSE_ERROR_CODE {
            return (300..=699).contains(&self.error_code).then_some(
                RTCIceCandidateErrorCause::AllocationRejected(ErrorCode::new(self.error_code)),
            );
        }
        RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE
            .into_iter()
            .find(|cause| cause.error_text() == self.error_text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stun::error_code::ErrorCode;

    #[test]
    fn a_rejected_allocation_reports_the_servers_code() {
        let cause = RTCIceCandidateErrorCause::AllocationRejected(ErrorCode::new(486));
        let event = RTCPeerConnectionIceErrorEvent::new("turn:h:3478".to_owned(), None, cause);
        assert_eq!(event.error_code, 486);
        assert_eq!(event.cause(), Some(cause));
    }

    #[test]
    fn every_other_cause_reports_701() {
        for cause in RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE {
            assert_eq!(cause.error_code(), 701);
            assert!(!cause.error_text().is_empty());
        }
    }

    #[test]
    fn every_cause_is_read_back_from_the_event() {
        let mut causes = RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE.to_vec();
        causes.extend(
            [300, 401, 486, 699]
                .map(|code| RTCIceCandidateErrorCause::AllocationRejected(ErrorCode::new(code))),
        );
        for cause in causes {
            let event = RTCPeerConnectionIceErrorEvent::new("stun:h".to_owned(), None, cause);
            assert_eq!(event.cause(), Some(cause));
        }
    }

    /// Stops compiling when a cause is added, as a reminder: a cause with no STUN error code
    /// must also go in `WITHOUT_STUN_RESPONSE`, or [`cause`] cannot read it back.
    ///
    /// [`cause`]: RTCPeerConnectionIceErrorEvent::cause
    #[test]
    fn every_cause_without_a_stun_response_is_listed() {
        use RTCIceCandidateErrorCause::*;
        let has_stun_response = |cause: RTCIceCandidateErrorCause| match cause {
            AllocationRejected(_) => true,
            UnsupportedServerUrl
            | ResolveFailed
            | ResolveTimedOut
            | ConnectFailed
            | ConnectTimedOut
            | ConnectionClosed
            | TlsNotConfigured
            | TlsCertificateRejected
            | TlsHandshakeFailed
            | TlsHandshakeTimedOut
            | AllocationTimedOut
            | Internal => false,
        };
        assert!(
            RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE
                .into_iter()
                .all(|cause| !has_stun_response(cause))
        );
    }

    #[test]
    fn the_texts_without_a_stun_response_are_distinct() {
        let texts: std::collections::HashSet<_> = RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE
            .iter()
            .map(RTCIceCandidateErrorCause::error_text)
            .collect();
        assert_eq!(
            texts.len(),
            RTCIceCandidateErrorCause::WITHOUT_STUN_RESPONSE.len()
        );
    }

    /// W3C: `errorText` is the server's reason text for a STUN error, so replacing the fixed
    /// text with it keeps the cause.
    #[test]
    fn a_rejection_keeps_its_cause_with_the_servers_reason_text() {
        let mut event = RTCPeerConnectionIceErrorEvent::new(
            "turn:h:3478".to_owned(),
            None,
            RTCIceCandidateErrorCause::AllocationRejected(ErrorCode::new(486)),
        );
        event.error_text = "Allocation Quota Reached".to_owned();
        assert_eq!(
            event.cause(),
            Some(RTCIceCandidateErrorCause::AllocationRejected(
                ErrorCode::new(486)
            ))
        );
    }

    /// The event can still be built field by field, as before; one built that way has a typed
    /// cause only when its values are those of one.
    #[test]
    fn an_event_built_from_fields_has_a_cause_only_if_its_values_match_one() {
        assert_eq!(RTCPeerConnectionIceErrorEvent::default().cause(), None);
        let event = RTCPeerConnectionIceErrorEvent {
            url: "stun:h".to_owned(),
            error_code: 701,
            error_text: "unreachable".to_owned(),
            ..Default::default()
        };
        assert_eq!(event.cause(), None);
        let event = RTCPeerConnectionIceErrorEvent {
            error_code: 701,
            error_text: RTCIceCandidateErrorCause::ResolveFailed
                .error_text()
                .to_owned(),
            ..Default::default()
        };
        assert_eq!(
            event.cause(),
            Some(RTCIceCandidateErrorCause::ResolveFailed)
        );
        let event = RTCPeerConnectionIceErrorEvent {
            error_code: 702,
            ..Default::default()
        };
        assert_eq!(event.cause(), None);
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
