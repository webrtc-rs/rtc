use serde::{Deserialize, Serialize};
use std::fmt;

/// ICEParameters includes the ICE username fragment
/// and password and other ICE-related parameters.
///
/// ## Specifications
///
/// * [MDN]
/// * [W3C]
///
/// [MDN]: https://developer.mozilla.org/en-US/docs/Web/API/RTCIceParameters
/// [W3C]: https://www.w3.org/TR/webrtc/#rtciceparameters
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RTCIceParameters {
    /// The ICE username fragment used for authentication.
    pub username_fragment: String,
    /// The ICE password used for authentication.
    pub password: String,
    /// Whether the remote peer is running in ICE Lite mode.
    pub ice_lite: bool,
}

/// Prints `[REDACTED]` for the password, so that it does not end up in a log.
impl fmt::Debug for RTCIceParameters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            username_fragment,
            password,
            ice_lite,
        } = self;
        let password = if password.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("RTCIceParameters")
            .field("username_fragment", username_fragment)
            .field("password", &password)
            .field("ice_lite", ice_lite)
            .finish()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn debug_does_not_print_the_password() {
        let parameters = RTCIceParameters {
            username_fragment: "fragment".to_owned(),
            password: "wonderland".to_owned(),
            ice_lite: false,
        };
        let text = format!("{parameters:?}");
        assert!(!text.contains("wonderland"), "{text}");
        assert!(text.contains("fragment") && text.contains("[REDACTED]"));
    }
}
