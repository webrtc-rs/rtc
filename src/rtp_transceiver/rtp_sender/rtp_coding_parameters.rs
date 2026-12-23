use crate::rtp_transceiver::{RtpStreamId, SSRC};

/// RTP coding parameters providing information for encoding and decoding.
///
/// Contains the RTP-level parameters that identify and configure a specific
/// encoding or decoding of a media stream. This includes the SSRC, optional
/// RID for simulcast identification, and parameters for retransmission (RTX)
/// and forward error correction (FEC).
///
/// # Fields
///
/// * `rid` - Optional RTP stream identifier, used in simulcast to identify quality layers (e.g., "q", "h", "f")
/// * `ssrc` - Synchronization source identifier, uniquely identifies this RTP stream
/// * `rtx` - Optional retransmission parameters for packet loss recovery
/// * `fec` - Optional forward error correction parameters
///
/// # Examples
///
/// ```
/// use rtc::rtp_transceiver::rtp_sender::RTCRtpCodingParameters;
///
/// // Basic parameters without retransmission or FEC
/// let params = RTCRtpCodingParameters::default().with_ssrc(12345);
/// ```
///
/// ```
/// use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodingParameters, RTCRtpRtxParameters};
///
/// // Simulcast layer with retransmission
/// let params = RTCRtpCodingParameters::default()
///     .with_rid("h".to_string()) // half resolution layer
///     .with_ssrc(12345)
///     .with_rtx(
///         RTCRtpRtxParameters::default().with_ssrc(12346), // RTX uses different SSRC
///     );
/// ```
///
/// # Specification
///
/// * [ORTC RTCRtpCodingParameters](http://draft.ortc.org/#dom-rtcrtpcodingparameters)
/// * [RFC 4588 - RTP Retransmission Payload Format](https://datatracker.ietf.org/doc/html/rfc4588)
/// * [RFC 8852 - RTP Stream Identifier](https://datatracker.ietf.org/doc/html/rfc8852)
#[derive(Default, Debug, Clone)]
#[non_exhaustive]
pub struct RTCRtpCodingParameters {
    /// RTP stream identifier for simulcast/layered streams, or `None` for a stream without one.
    ///
    /// An empty one is not valid (RFC 8851 section 10), and an error when a transceiver is made with
    /// it.
    pub rid: Option<RtpStreamId>,

    /// Synchronization source identifier
    pub ssrc: Option<SSRC>,
    /// RTX (retransmission) parameters
    pub rtx: Option<RTCRtpRtxParameters>,
    /// FEC (forward error correction) parameters
    pub fec: Option<RTCRtpFecParameters>,
}

impl RTCRtpCodingParameters {
    /// Sets [`rid`](Self::rid).
    pub fn with_rid(mut self, rid: RtpStreamId) -> Self {
        self.rid = Some(rid);
        self
    }

    /// Sets [`ssrc`](Self::ssrc).
    pub fn with_ssrc(mut self, ssrc: SSRC) -> Self {
        self.ssrc = Some(ssrc);
        self
    }

    /// Sets [`rtx`](Self::rtx).
    pub fn with_rtx(mut self, rtx: RTCRtpRtxParameters) -> Self {
        self.rtx = Some(rtx);
        self
    }

    /// Sets [`fec`](Self::fec).
    pub fn with_fec(mut self, fec: RTCRtpFecParameters) -> Self {
        self.fec = Some(fec);
        self
    }
}

/// RTX parameters for retransmission streams.
///
/// Configures a separate RTP stream used for retransmitting lost packets.
/// The RTX stream uses its own SSRC to avoid interfering with the original
/// media stream.
///
/// # Examples
///
/// ```
/// use rtc::rtp_transceiver::rtp_sender::RTCRtpRtxParameters;
///
/// // Different from the main stream's SSRC
/// let rtx = RTCRtpRtxParameters::default().with_ssrc(67890);
/// ```
///
/// # Specification
///
/// * [ORTC RTCRtpRtxParameters](https://draft.ortc.org/#dom-rtcrtprtxparameters)
/// * [RFC 4588 - RTP Retransmission Payload Format](https://datatracker.ietf.org/doc/html/rfc4588)
#[derive(Default, Debug, Clone)]
#[non_exhaustive]
pub struct RTCRtpRtxParameters {
    /// SSRC for the RTX stream
    pub ssrc: SSRC,
}

impl RTCRtpRtxParameters {
    /// Sets [`ssrc`](Self::ssrc).
    pub fn with_ssrc(mut self, ssrc: SSRC) -> Self {
        self.ssrc = ssrc;
        self
    }
}

/// FEC parameters for forward error correction streams.
///
/// Configures a separate RTP stream used for forward error correction,
/// allowing receivers to recover from packet loss without retransmission.
/// The FEC stream uses its own SSRC.
///
/// # Examples
///
/// ```
/// use rtc::rtp_transceiver::rtp_sender::RTCRtpFecParameters;
///
/// // Different from the main stream's SSRC
/// let fec = RTCRtpFecParameters::default().with_ssrc(99999);
/// ```
///
/// # Specification
///
/// * [ORTC RTCRtpFecParameters](https://draft.ortc.org/#dom-rtcrtpfecparameters)
/// * [RFC 5109 - RTP Payload Format for Generic FEC](https://datatracker.ietf.org/doc/html/rfc5109)
#[derive(Default, Debug, Clone)]
#[non_exhaustive]
pub struct RTCRtpFecParameters {
    /// SSRC for the FEC stream
    pub ssrc: SSRC,
}

impl RTCRtpFecParameters {
    /// Sets [`ssrc`](Self::ssrc).
    pub fn with_ssrc(mut self, ssrc: SSRC) -> Self {
        self.ssrc = ssrc;
        self
    }
}
