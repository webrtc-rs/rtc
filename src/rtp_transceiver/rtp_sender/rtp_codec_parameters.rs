use crate::rtp_transceiver::PayloadType;
use crate::rtp_transceiver::rtp_sender::rtp_codec::RTCRtpCodec;

/// RTP codec parameters including negotiated payload type.
///
/// Represents a codec that an RtpSender can use, along with its negotiated
/// payload type and additional metadata.
///
/// ## Specifications
///
/// * [W3C](https://www.w3.org/TR/webrtc/#rtcrtpcodecparameters)
#[derive(Default, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RTCRtpCodecParameters {
    /// The codec capability information
    pub rtp_codec: RTCRtpCodec,
    /// The negotiated RTP payload type
    pub payload_type: PayloadType,
}

impl RTCRtpCodecParameters {
    /// Sets [`rtp_codec`](Self::rtp_codec).
    pub fn with_rtp_codec(mut self, rtp_codec: RTCRtpCodec) -> Self {
        self.rtp_codec = rtp_codec;
        self
    }

    /// Sets [`payload_type`](Self::payload_type).
    pub fn with_payload_type(mut self, payload_type: PayloadType) -> Self {
        self.payload_type = payload_type;
        self
    }
}
