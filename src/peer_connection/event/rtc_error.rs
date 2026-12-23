use std::fmt;

/// The error in an error event, such as
/// [`RTCDataChannelEvent::OnError`](crate::peer_connection::event::RTCDataChannelEvent::OnError).
///
/// It says what kind of failure happened, and the message has the details. Methods do not return it:
/// they return [`shared::error::Error`].
///
/// # Examples
///
/// ```
/// use rtc::peer_connection::event::{RTCError, RTCErrorDetailType};
///
/// let error = RTCError::new(RTCErrorDetailType::SctpFailure, "the DTLS transport has failed");
/// assert_eq!(error.to_string(), "sctp-failure: the DTLS transport has failed");
/// ```
///
/// # Specification
///
/// See [RTCError](https://www.w3.org/TR/webrtc/#rtcerror-interface). The `name` that it has there is
/// left out, because it is always `OperationError`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RTCError {
    /// The kind of failure.
    pub error_detail: RTCErrorDetailType,

    /// A description for humans. Its text can change in any version.
    pub message: String,

    /// The line of the SDP with the error, for
    /// [`SdpSyntaxError`](RTCErrorDetailType::SdpSyntaxError). The first line is 1.
    pub sdp_line_number: Option<u32>,

    /// The SCTP cause code (RFC 9260 §3.3.10), for [`SctpFailure`](RTCErrorDetailType::SctpFailure).
    /// `None` if it is not known, or if SCTP was not what failed.
    pub sctp_cause_code: Option<u16>,

    /// The fatal DTLS alert that was received, for
    /// [`DtlsFailure`](RTCErrorDetailType::DtlsFailure).
    pub received_alert: Option<u8>,

    /// The fatal DTLS alert that was sent, for [`DtlsFailure`](RTCErrorDetailType::DtlsFailure).
    pub sent_alert: Option<u8>,
}

impl RTCError {
    /// Creates an error with a message, and `None` in all other fields.
    pub fn new(error_detail: RTCErrorDetailType, message: impl Into<String>) -> Self {
        Self {
            error_detail,
            message: message.into(),
            sdp_line_number: None,
            sctp_cause_code: None,
            received_alert: None,
            sent_alert: None,
        }
    }
}

impl fmt::Display for RTCError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error_detail, self.message)
    }
}

impl std::error::Error for RTCError {}

/// The kind of failure that an [`RTCError`] is about.
///
/// # Specification
///
/// See [RTCErrorDetailType](https://www.w3.org/TR/webrtc/#rtcerrordetailtype-enum)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RTCErrorDetailType {
    /// The data channel has failed.
    DataChannelFailure,

    /// The DTLS handshake has failed, or a fatal error has ended the connection.
    DtlsFailure,

    /// The certificate of the remote matches none of the fingerprints in its session description.
    FingerprintFailure,

    /// The SCTP handshake has failed, or an error has ended the association or its transport.
    SctpFailure,

    /// The syntax of the SDP is not valid.
    SdpSyntaxError,

    /// The hardware encoder has no resources for the operation.
    HardwareEncoderNotAvailable,

    /// The hardware encoder does not support the parameters.
    HardwareEncoderError,
}

impl fmt::Display for RTCErrorDetailType {
    /// Writes the name that W3C webrtc-pc has for it, such as `sctp-failure`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DataChannelFailure => "data-channel-failure",
            Self::DtlsFailure => "dtls-failure",
            Self::FingerprintFailure => "fingerprint-failure",
            Self::SctpFailure => "sctp-failure",
            Self::SdpSyntaxError => "sdp-syntax-error",
            Self::HardwareEncoderNotAvailable => "hardware-encoder-not-available",
            Self::HardwareEncoderError => "hardware-encoder-error",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names in the IDL of W3C webrtc-pc section 11.2.
    #[test]
    fn error_details_have_the_names_of_w3c() {
        for (detail, name) in [
            (
                RTCErrorDetailType::DataChannelFailure,
                "data-channel-failure",
            ),
            (RTCErrorDetailType::DtlsFailure, "dtls-failure"),
            (
                RTCErrorDetailType::FingerprintFailure,
                "fingerprint-failure",
            ),
            (RTCErrorDetailType::SctpFailure, "sctp-failure"),
            (RTCErrorDetailType::SdpSyntaxError, "sdp-syntax-error"),
            (
                RTCErrorDetailType::HardwareEncoderNotAvailable,
                "hardware-encoder-not-available",
            ),
            (
                RTCErrorDetailType::HardwareEncoderError,
                "hardware-encoder-error",
            ),
        ] {
            assert_eq!(detail.to_string(), name);
        }
    }
}
