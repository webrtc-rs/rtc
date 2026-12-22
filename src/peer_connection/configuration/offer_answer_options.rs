/// Options for creating SDP answers.
///
/// Controls various aspects of the answer creation process, particularly
/// voice activity detection settings.
///
/// # Examples
///
/// ```
/// use rtc::peer_connection::configuration::RTCAnswerOptions;
///
/// let options = RTCAnswerOptions::default().with_voice_activity_detection(true);
/// ```
#[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
#[non_exhaustive]
pub struct RTCAnswerOptions {
    /// Enable voice activity detection (VAD) for audio tracks.
    ///
    /// When enabled, silence detection can be used to reduce bandwidth
    /// by not transmitting during silent periods. This can save bandwidth
    /// but may affect audio quality perception.
    ///
    /// **Default:** `false`
    pub voice_activity_detection: bool,
}

impl RTCAnswerOptions {
    /// Sets [`voice_activity_detection`](Self::voice_activity_detection).
    pub fn with_voice_activity_detection(mut self, voice_activity_detection: bool) -> Self {
        self.voice_activity_detection = voice_activity_detection;
        self
    }
}

/// Options for creating SDP offers.
///
/// Controls various aspects of the offer creation process, particularly
/// ICE restart behavior.
///
/// # Examples
///
/// ```
/// use rtc::peer_connection::configuration::RTCOfferOptions;
///
/// // Create offer with ICE restart
/// let options = RTCOfferOptions::default().with_ice_restart(true);
/// ```
///
/// ## Specifications
///
/// * [W3C RTCOfferOptions](https://www.w3.org/TR/webrtc/#dictionary-rtcofferoptions-members)
#[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
#[non_exhaustive]
pub struct RTCOfferOptions {
    /// Force ICE restart with new credentials.
    ///
    /// When `true`, the generated offer will contain new ICE credentials,
    /// forcing the ICE agent to restart the gathering process. This is useful
    /// when network conditions change or to recover from connection failures.
    ///
    /// **Use when:**
    /// - Network conditions have changed (WiFi to cellular, VPN changes)
    /// - Connection has failed and needs recovery
    /// - Switching between networks
    ///
    /// **Default:** `false`
    pub ice_restart: bool,
}

impl RTCOfferOptions {
    /// Sets [`ice_restart`](Self::ice_restart).
    pub fn with_ice_restart(mut self, ice_restart: bool) -> Self {
        self.ice_restart = ice_restart;
        self
    }
}
