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
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RTCRtpEncodingParameters {
    /// Base coding parameters (RID, SSRC, RTX, FEC)
    pub rtp_coding_parameters: RTCRtpCodingParameters,
    /// Whether this encoding is to be sent; `true` by default.
    ///
    /// Not acted on yet: what the application writes is sent, whatever the value.
    pub active: bool,
    /// The codec of this encoding, or `None` for any that is negotiated. The interceptors then take
    /// the stream to have the first negotiated codec that is not for repair, such as RTX.
    ///
    /// A codec that the media engine does not have is an error when a transceiver is made with it.
    pub codec: Option<RTCRtpCodec>,
    /// Maximum bitrate in bits per second, or `None` for no limit.
    ///
    /// For the application's encoder. The library does not enforce it.
    pub max_bitrate: Option<u32>,
    /// Maximum framerate in frames per second
    ///
    /// For the application's encoder. The library does not enforce it.
    pub max_framerate: Option<f64>,
    /// Resolution scaling factor (must be >= 1.0)
    ///
    /// For the application's encoder. The library does not scale.
    pub scale_resolution_down_by: Option<f64>,
}

impl Default for RTCRtpEncodingParameters {
    fn default() -> Self {
        Self {
            rtp_coding_parameters: RTCRtpCodingParameters::default(),
            active: true,
            codec: None,
            max_bitrate: None,
            max_framerate: None,
            scale_resolution_down_by: None,
        }
    }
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
        self.codec = Some(codec);
        self
    }

    /// Sets [`max_bitrate`](Self::max_bitrate).
    pub fn with_max_bitrate(mut self, max_bitrate: u32) -> Self {
        self.max_bitrate = Some(max_bitrate);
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
