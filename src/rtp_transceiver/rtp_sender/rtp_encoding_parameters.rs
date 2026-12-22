use crate::rtp_transceiver::rtp_sender::rtp_codec::RTCRtpCodec;
use crate::rtp_transceiver::rtp_sender::rtp_coding_parameters::RTCRtpCodingParameters;

/// RTP encoding parameters for individual encodings in a simulcast or layered stream.
///
/// This is a subset of the ORTC specification since this implementation
/// doesn't perform encoding directly.
///
/// ## Specifications
///
/// * [ORTC](http://draft.ortc.org/#dom-rtcrtpencodingparameters)
#[derive(Default, Debug, Clone)]
#[non_exhaustive]
pub struct RTCRtpEncodingParameters {
    /// Base coding parameters (RID, SSRC, RTX, FEC)
    pub rtp_coding_parameters: RTCRtpCodingParameters,
    /// Whether this encoding is actively being transmitted
    pub active: bool,
    /// Codec to use for this encoding
    pub codec: RTCRtpCodec,
    /// Maximum bitrate in bits per second
    pub max_bitrate: u32,
    /// Maximum framerate in frames per second
    pub max_framerate: Option<f64>,
    /// Resolution scaling factor (must be >= 1.0)
    pub scale_resolution_down_by: Option<f64>,
}

impl RTCRtpEncodingParameters {
    /// Sets [`rtp_coding_parameters`](Self::rtp_coding_parameters).
    pub fn with_rtp_coding_parameters(
        mut self,
        rtp_coding_parameters: RTCRtpCodingParameters,
    ) -> Self {
        self.rtp_coding_parameters = rtp_coding_parameters;
        self
    }

    /// Sets [`active`](Self::active).
    pub fn with_active(mut self, active: bool) -> Self {
        self.active = active;
        self
    }

    /// Sets [`codec`](Self::codec).
    pub fn with_codec(mut self, codec: RTCRtpCodec) -> Self {
        self.codec = codec;
        self
    }

    /// Sets [`max_bitrate`](Self::max_bitrate).
    pub fn with_max_bitrate(mut self, max_bitrate: u32) -> Self {
        self.max_bitrate = max_bitrate;
        self
    }

    /// Sets [`max_framerate`](Self::max_framerate).
    pub fn with_max_framerate(mut self, max_framerate: f64) -> Self {
        self.max_framerate = Some(max_framerate);
        self
    }

    /// Sets [`scale_resolution_down_by`](Self::scale_resolution_down_by).
    pub fn with_scale_resolution_down_by(mut self, scale_resolution_down_by: f64) -> Self {
        self.scale_resolution_down_by = Some(scale_resolution_down_by);
        self
    }
}
