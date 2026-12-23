use serde::{Deserialize, Serialize};
use std::fmt;

use shared::error::{Error, Result};

/// ICEServer describes a single STUN and TURN server that can be used by
/// the ICEAgent to establish a connection with a peer.
///
/// ## Specifications
///
/// * [W3C]
///
/// [W3C]: https://www.w3.org/TR/webrtc/#dom-rtciceserver
#[derive(Default, Clone, PartialEq, Serialize, Deserialize, Hash)]
#[non_exhaustive]
pub struct RTCIceServer {
    /// The URLs representing the STUN or TURN servers.
    pub urls: Vec<String>,
    /// The username to use when authenticating with a TURN server.
    pub username: String,
    /// The credential (password or token) to use when authenticating with a TURN server.
    pub credential: String,
}

/// Prints `[REDACTED]` for the credential, so that it does not end up in a log.
impl fmt::Debug for RTCIceServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            urls,
            username,
            credential,
        } = self;
        let credential = if credential.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("RTCIceServer")
            .field("urls", urls)
            .field("username", username)
            .field("credential", &credential)
            .finish()
    }
}

impl RTCIceServer {
    /// Sets [`urls`](Self::urls).
    pub fn with_urls(mut self, urls: Vec<String>) -> Self {
        self.urls = urls;
        self
    }

    /// Sets [`username`](Self::username).
    pub fn with_username(mut self, username: String) -> Self {
        self.username = username;
        self
    }

    /// Sets [`credential`](Self::credential).
    pub fn with_credential(mut self, credential: String) -> Self {
        self.credential = credential;
        self
    }
}

impl RTCIceServer {
    pub(crate) fn parse_url(&self, url_str: &str) -> Result<ice::url::Url> {
        ice::url::Url::parse_url(url_str)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        self.urls()?;
        Ok(())
    }

    /// Parses and returns the parsed ICE URLs, validating TURN credentials if necessary.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Any entry in `urls` is not a well-formed STUN/TURN URL
    /// - A `turn:` or `turns:` URL is present but `username` or `credential` is empty
    ///   (`ErrNoTurnCredentials`)
    pub fn urls(&self) -> Result<Vec<ice::url::Url>> {
        let mut urls = vec![];

        for url_str in &self.urls {
            let mut url = self.parse_url(url_str)?;
            if url.scheme == ice::url::SchemeType::Turn || url.scheme == ice::url::SchemeType::Turns
            {
                // https://www.w3.org/TR/webrtc/#set-the-configuration (step #11.3.2)
                if self.username.is_empty() || self.credential.is_empty() {
                    return Err(Error::ErrNoTurnCredentials);
                }

                url.username.clone_from(&self.username);
                url.password.clone_from(&self.credential);
            }

            urls.push(url);
        }

        Ok(urls)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn debug_does_not_print_the_credential() {
        let server = RTCIceServer::default()
            .with_urls(vec!["turn:example.org".to_owned()])
            .with_username("alice".to_owned())
            .with_credential("wonderland".to_owned());
        let text = format!("{server:?}");
        assert!(!text.contains("wonderland"), "{text}");
        assert!(text.contains("alice") && text.contains("[REDACTED]"));

        // A missing credential can still be seen.
        let text = format!("{:?}", server.with_credential(String::new()));
        assert!(text.contains("credential: \"\""), "{text}");
    }

    #[test]
    fn test_ice_server_validate_success() {
        let tests = vec![
            (
                RTCIceServer {
                    urls: vec!["turn:192.158.29.39?transport=udp".to_owned()],
                    username: "unittest".to_owned(),
                    credential: "placeholder".to_owned(),
                },
                true,
            ),
            (
                RTCIceServer {
                    urls: vec!["turn:[2001:db8:1234:5678::1]?transport=udp".to_owned()],
                    username: "unittest".to_owned(),
                    credential: "placeholder".to_owned(),
                },
                true,
            ),
            /*TODO:(ICEServer{
                URLs:     []string{"turn:192.158.29.39?transport=udp"},
                Username: "unittest".to_owned(),
                Credential: OAuthCredential{
                    MACKey:      "WmtzanB3ZW9peFhtdm42NzUzNG0=",
                    AccessToken: "AAwg3kPHWPfvk9bDFL936wYvkoctMADzQ5VhNDgeMR3+ZlZ35byg972fW8QjpEl7bx91YLBPFsIhsxloWcXPhA==",
                },
                CredentialType: ICECredentialTypeOauth,
            }, true),*/
        ];

        for (ice_server, expected_validate) in tests {
            let result = ice_server.urls();
            assert_eq!(result.is_ok(), expected_validate);
        }
    }

    #[test]
    fn test_ice_server_validate_failure() {
        let tests = vec![
            (
                RTCIceServer {
                    urls: vec!["turn:192.158.29.39?transport=udp".to_owned()],
                    ..Default::default()
                },
                Error::ErrNoTurnCredentials,
            ),
            (
                RTCIceServer {
                    urls: vec!["turn:192.158.29.39?transport=udp".to_owned()],
                    username: "unittest".to_owned(),
                    credential: String::new(),
                },
                Error::ErrNoTurnCredentials,
            ),
            (
                RTCIceServer {
                    urls: vec!["turn:192.158.29.39?transport=udp".to_owned()],
                    username: "unittest".to_owned(),
                    credential: String::new(),
                },
                Error::ErrNoTurnCredentials,
            ),
            (
                RTCIceServer {
                    urls: vec!["turn:192.158.29.39?transport=udp".to_owned()],
                    username: "unittest".to_owned(),
                    credential: String::new(),
                },
                Error::ErrNoTurnCredentials,
            ),
        ];

        for (ice_server, expected_err) in tests {
            if let Err(err) = ice_server.urls() {
                assert_eq!(err, expected_err, "{ice_server:?} with err {err:?}");
            } else {
                panic!("expected error, but got ok");
            }
        }
    }

    #[test]
    fn test_ice_server_validate_failure_err_stun_query() {
        let tests = vec![(
            RTCIceServer {
                urls: vec!["stun:google.de?transport=udp".to_owned()],
                username: "unittest".to_owned(),
                credential: String::new(),
            },
            Error::ErrStunQuery,
        )];

        for (ice_server, expected_err) in tests {
            if let Err(err) = ice_server.urls() {
                assert_eq!(err, expected_err, "{ice_server:?} with err {err:?}");
            } else {
                panic!("expected error, but got ok");
            }
        }
    }
}
