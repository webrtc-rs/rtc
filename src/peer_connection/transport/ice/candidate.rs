use serde::{Deserialize, Serialize};
use std::fmt;

use super::candidate_type::RTCIceCandidateType;
use super::protocol::RTCIceProtocol;
use ice::tcp_type::TcpType;
use ice::url::{ProtoType, SchemeType, Url};
use shared::error::{Error, Result};

pub use ice::candidate::{
    Candidate, CandidateConfig, candidate_host::CandidateHostConfig,
    candidate_peer_reflexive::CandidatePeerReflexiveConfig, candidate_relay::CandidateRelayConfig,
    candidate_server_reflexive::CandidateServerReflexiveConfig,
};

/// The role an ICE-TCP candidate takes when a pair is checked (RFC 6544 §4.5).
///
/// Carried by [`RTCIceCandidate::tcp_type`]; meaningless for UDP candidates, which leave it
/// [`Unspecified`](RTCIceTcpCandidateType::Unspecified).
#[derive(Default, PartialEq, Eq, Debug, Copy, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RTCIceTcpCandidateType {
    /// Not a TCP candidate, or the type was absent.
    #[default]
    Unspecified,

    /// Opens the connection. Its port is the discard placeholder 9, not a bound one, since an
    /// active candidate listens on nothing.
    #[serde(rename = "active")]
    Active,

    /// Accepts the connection; its port is the local listener's.
    #[serde(rename = "passive")]
    Passive,

    /// Both ends open simultaneously.
    #[serde(rename = "so")]
    SimultaneousOpen,
}

impl From<TcpType> for RTCIceTcpCandidateType {
    fn from(t: TcpType) -> Self {
        match t {
            TcpType::Unspecified => RTCIceTcpCandidateType::Unspecified,
            TcpType::Active => RTCIceTcpCandidateType::Active,
            TcpType::Passive => RTCIceTcpCandidateType::Passive,
            TcpType::SimultaneousOpen => RTCIceTcpCandidateType::SimultaneousOpen,
            _ => RTCIceTcpCandidateType::Unspecified,
        }
    }
}

impl RTCIceTcpCandidateType {
    /// Converts to the ICE agent's own representation.
    pub fn to_ice(self) -> TcpType {
        match self {
            RTCIceTcpCandidateType::Unspecified => TcpType::Unspecified,
            RTCIceTcpCandidateType::Active => TcpType::Active,
            RTCIceTcpCandidateType::Passive => TcpType::Passive,
            RTCIceTcpCandidateType::SimultaneousOpen => TcpType::SimultaneousOpen,
        }
    }
}

/// The protocol used to reach the STUN/TURN server that produced a candidate.
///
/// Carried by [`RTCIceCandidate::relay_protocol`]; only meaningful for relay candidates.
#[derive(Default, PartialEq, Eq, Debug, Copy, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RTCIceServerTransportProtocol {
    /// Not a relay candidate, or the protocol was absent.
    #[default]
    Unspecified,

    /// Reached over UDP.
    #[serde(rename = "udp")]
    Udp,
    /// Reached over TCP.
    #[serde(rename = "tcp")]
    Tcp,
    /// Reached over TLS.
    #[serde(rename = "tls")]
    Tls,
}

impl RTCIceServerTransportProtocol {
    /// Returns the protocol used to reach the TURN server named by `url`.
    ///
    /// `turns:` over TCP is TLS, `turn:` follows its `transport` parameter (UDP by
    /// default), and any other or unparsable URL, including `turns:` over UDP (DTLS),
    /// is `Unspecified`.
    pub(crate) fn from_server_url(url: &str) -> Self {
        let Ok(url) = Url::parse_url(url) else {
            return Self::Unspecified;
        };
        match (url.scheme, url.proto) {
            (SchemeType::Turns, ProtoType::Tcp) => Self::Tls,
            (SchemeType::Turn, ProtoType::Udp) => Self::Udp,
            (SchemeType::Turn, ProtoType::Tcp) => Self::Tcp,
            _ => Self::Unspecified,
        }
    }
}

/// ICECandidate represents a ice candidate
///
/// ## Specifications
///
/// * [MDN]
/// * [W3C]
///
/// [MDN]: https://developer.mozilla.org/en-US/docs/Web/API/RTCIceCandidate
/// [W3C]: https://www.w3.org/TR/webrtc/#rtcicecandidate-interface
#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RTCIceCandidate {
    /// The unique identifier of this candidate.
    pub id: String,
    /// The foundation of the candidate, used to group candidates of the same type.
    pub foundation: String,
    /// The priority of this candidate.
    pub priority: u32,
    /// The IP address of the candidate.
    pub address: String,
    /// The transport protocol (UDP or TCP) used by this candidate.
    pub protocol: RTCIceProtocol,
    /// The port number of the candidate.
    pub port: u16,
    /// The candidate type (host, srflx, prflx, relay).
    pub typ: RTCIceCandidateType,
    /// The ICE component (1 for RTP, 2 for RTCP).
    pub component: u16,
    /// The related IP address, if this is a reflexive or relay candidate.
    pub related_address: String,
    /// The related port number, if this is a reflexive or relay candidate.
    pub related_port: u16,
    /// The TCP candidate type (active, passive, so), if this is a TCP candidate.
    pub tcp_type: RTCIceTcpCandidateType,
    /// The relay protocol (UDP, TCP, TLS), if this is a relay candidate.
    pub relay_protocol: RTCIceServerTransportProtocol,
    /// The URL of the STUN/TURN server used to gather this candidate, if any.
    pub url: Option<String>,
}

impl RTCIceCandidate {
    /// Sets [`id`](Self::id).
    pub fn with_id(mut self, id: String) -> Self {
        self.id = id;
        self
    }

    /// Sets [`foundation`](Self::foundation).
    pub fn with_foundation(mut self, foundation: String) -> Self {
        self.foundation = foundation;
        self
    }

    /// Sets [`priority`](Self::priority).
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    /// Sets [`address`](Self::address).
    pub fn with_address(mut self, address: String) -> Self {
        self.address = address;
        self
    }

    /// Sets [`protocol`](Self::protocol).
    pub fn with_protocol(mut self, protocol: RTCIceProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Sets [`port`](Self::port).
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Sets [`typ`](Self::typ).
    pub fn with_typ(mut self, typ: RTCIceCandidateType) -> Self {
        self.typ = typ;
        self
    }

    /// Sets [`component`](Self::component).
    pub fn with_component(mut self, component: u16) -> Self {
        self.component = component;
        self
    }

    /// Sets [`related_address`](Self::related_address).
    pub fn with_related_address(mut self, related_address: String) -> Self {
        self.related_address = related_address;
        self
    }

    /// Sets [`related_port`](Self::related_port).
    pub fn with_related_port(mut self, related_port: u16) -> Self {
        self.related_port = related_port;
        self
    }

    /// Sets [`tcp_type`](Self::tcp_type).
    pub fn with_tcp_type(mut self, tcp_type: RTCIceTcpCandidateType) -> Self {
        self.tcp_type = tcp_type;
        self
    }

    /// Sets [`relay_protocol`](Self::relay_protocol).
    pub fn with_relay_protocol(mut self, relay_protocol: RTCIceServerTransportProtocol) -> Self {
        self.relay_protocol = relay_protocol;
        self
    }

    /// Sets [`url`](Self::url).
    pub fn with_url(mut self, url: String) -> Self {
        self.url = Some(url);
        self
    }
}

/// Local routing keeps each base, but the peer only needs one copy of
/// an advertised address shared by several local interfaces.
pub(crate) fn first_advertisement(candidates: &[Candidate], index: usize) -> bool {
    !candidates[..index]
        .iter()
        .any(|c| c.equal(&candidates[index]))
}

pub(crate) fn rtc_ice_candidates_from_ice_candidates(
    ice_candidates: &[Candidate],
) -> Vec<RTCIceCandidate> {
    ice_candidates
        .iter()
        .enumerate()
        .filter(|(index, _)| first_advertisement(ice_candidates, *index))
        .map(|(_, c)| c.into())
        .collect()
}

impl From<&Candidate> for RTCIceCandidate {
    fn from(c: &Candidate) -> Self {
        let typ: RTCIceCandidateType = c.candidate_type().into();
        let protocol = RTCIceProtocol::from(c.network_type().network_short().as_str());
        let (related_address, related_port) = if let Some(ra) = c.related_address() {
            (ra.address, ra.port)
        } else {
            (String::new(), 0)
        };

        RTCIceCandidate {
            id: c.id().to_string(),
            foundation: c.foundation(),
            priority: c.priority(),
            address: c.address().to_string(),
            protocol,
            port: c.port(),
            component: c.component(),
            typ,
            tcp_type: c.tcp_type().into(),
            related_address,
            related_port,
            relay_protocol: match (typ, c.url()) {
                (RTCIceCandidateType::Relay, Some(url)) => {
                    RTCIceServerTransportProtocol::from_server_url(url)
                }
                _ => RTCIceServerTransportProtocol::Unspecified,
            },
            url: c.url().map(|u| u.to_string()),
        }
    }
}

impl RTCIceCandidate {
    pub(crate) fn to_ice(&self) -> Result<Candidate> {
        let candidate_id = self.id.clone();
        let base_config = CandidateConfig::default()
            .with_candidate_id(candidate_id)
            .with_network(self.protocol.to_string())
            .with_address(self.address.clone())
            .with_port(self.port)
            .with_component(self.component)
            .with_foundation(self.foundation.clone())
            .with_priority(self.priority);

        let c = match self.typ {
            RTCIceCandidateType::Host => {
                let config = CandidateHostConfig::default()
                    .with_base_config(base_config)
                    .with_tcp_type(self.tcp_type.to_ice());
                config.new_candidate_host()?
            }
            RTCIceCandidateType::Srflx => {
                let mut config = CandidateServerReflexiveConfig::default()
                    .with_base_config(base_config)
                    .with_rel_addr(self.related_address.clone())
                    .with_rel_port(self.related_port);
                config.url = self.url.clone();
                config.new_candidate_server_reflexive()?
            }
            RTCIceCandidateType::Prflx => {
                let config = CandidatePeerReflexiveConfig::default()
                    .with_base_config(base_config)
                    .with_rel_addr(self.related_address.clone())
                    .with_rel_port(self.related_port);
                config.new_candidate_peer_reflexive()?
            }
            RTCIceCandidateType::Relay => {
                let mut config = CandidateRelayConfig::default()
                    .with_base_config(base_config)
                    .with_rel_addr(self.related_address.clone())
                    .with_rel_port(self.related_port);
                config.url = self.url.clone();
                config.new_candidate_relay()?
            }
            _ => return Err(Error::ErrICECandidateTypeUnknown),
        };

        Ok(c)
    }

    /// Converts this candidate into an [`RTCIceCandidateInit`] suitable for signaling.
    ///
    /// # Errors
    ///
    /// Returns an error if this candidate's type is not one this crate can serialize
    /// (`ErrICECandidateTypeUnknown`), or if its address cannot be re-encoded.
    ///
    /// # Specification
    ///
    /// See [RTCIceCandidate.toJSON()](https://www.w3.org/TR/webrtc/#dom-rtcicecandidate-tojson)
    pub fn to_json(&self) -> Result<RTCIceCandidateInit> {
        let candidate = self.to_ice()?;

        Ok(RTCIceCandidateInit {
            candidate: format!("candidate:{}", candidate.marshal()),
            sdp_mid: Some("".to_owned()),
            sdp_mline_index: Some(0u16),
            username_fragment: None,
            url: None,
        })
    }
}

impl fmt::Display for RTCIceCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {}:{}{}",
            self.protocol, self.typ, self.address, self.port, self.related_address,
        )
    }
}

/// ICECandidateInit is used to serialize ice candidates
#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RTCIceCandidateInit {
    /// The candidate-attribute string as defined in RFC 8839 §5.1.
    pub candidate: String,
    /// The identifier of the "m=" section in the SDP that this candidate is associated with.
    pub sdp_mid: Option<String>,
    /// The index of the "m=" section in the SDP that this candidate is associated with.
    #[serde(rename = "sdpMLineIndex")]
    pub sdp_mline_index: Option<u16>,
    /// The username fragment used for ICE authentication.
    pub username_fragment: Option<String>,
    /// The URL of the STUN or TURN server used to gather this candidate.
    ///
    /// Per W3C spec, this field is only meaningful for local candidates of type
    /// "srflx" (server reflexive) or "relay". For other candidate types, this
    /// field should be `None`.
    ///
    /// This is a sansio extension - since gathering happens externally in the
    /// sansio architecture, the application must provide this URL when adding
    /// local candidates that were gathered from STUN/TURN servers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl RTCIceCandidateInit {
    /// Sets [`candidate`](Self::candidate).
    pub fn with_candidate(mut self, candidate: String) -> Self {
        self.candidate = candidate;
        self
    }

    /// Sets [`sdp_mid`](Self::sdp_mid).
    pub fn with_sdp_mid(mut self, sdp_mid: String) -> Self {
        self.sdp_mid = Some(sdp_mid);
        self
    }

    /// Sets [`sdp_mline_index`](Self::sdp_mline_index).
    pub fn with_sdp_mline_index(mut self, sdp_mline_index: u16) -> Self {
        self.sdp_mline_index = Some(sdp_mline_index);
        self
    }

    /// Sets [`username_fragment`](Self::username_fragment).
    pub fn with_username_fragment(mut self, username_fragment: String) -> Self {
        self.username_fragment = Some(username_fragment);
        self
    }

    /// Sets [`url`](Self::url).
    pub fn with_url(mut self, url: String) -> Self {
        self.url = Some(url);
        self
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_ice_candidate_serialization() {
        let tests = vec![
            (
                RTCIceCandidateInit {
                    candidate: "candidate:abc123".to_string(),
                    sdp_mid: Some("0".to_string()),
                    sdp_mline_index: Some(0),
                    username_fragment: Some("def".to_string()),
                    url: None,
                },
                r#"{"candidate":"candidate:abc123","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"def"}"#,
            ),
            (
                RTCIceCandidateInit {
                    candidate: "candidate:abc123".to_string(),
                    sdp_mid: None,
                    sdp_mline_index: None,
                    username_fragment: None,
                    url: None,
                },
                r#"{"candidate":"candidate:abc123","sdpMid":null,"sdpMLineIndex":null,"usernameFragment":null}"#,
            ),
            (
                RTCIceCandidateInit {
                    candidate: "candidate:relay123".to_string(),
                    sdp_mid: Some("0".to_string()),
                    sdp_mline_index: Some(0),
                    username_fragment: None,
                    url: Some("turn:turn.example.com:3478".to_string()),
                },
                r#"{"candidate":"candidate:relay123","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":null,"url":"turn:turn.example.com:3478"}"#,
            ),
        ];

        for (candidate_init, expected_string) in tests {
            let result = serde_json::to_string(&candidate_init);
            assert!(result.is_ok(), "testCase: marshal err: {result:?}");
            let candidate_data = result.unwrap();
            assert_eq!(candidate_data, expected_string, "string is not expected");

            let result = serde_json::from_str::<RTCIceCandidateInit>(&candidate_data);
            assert!(result.is_ok(), "testCase: unmarshal err: {result:?}");
            if let Ok(actual_candidate_init) = result {
                assert_eq!(actual_candidate_init, candidate_init);
            }
        }
    }

    #[test]
    fn relay_protocol_follows_the_server_url() {
        use RTCIceServerTransportProtocol::*;
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turn:h:3478"),
            Udp
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turn:h:3478?transport=udp"),
            Udp
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turn:h:3478?transport=tcp"),
            Tcp
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turns:h:443?transport=tcp"),
            Tls
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turns:h:5349"),
            Tls
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("turns:h:5349?transport=udp"),
            Unspecified
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("stun:h:3478"),
            Unspecified
        );
        assert_eq!(
            RTCIceServerTransportProtocol::from_server_url("not a url"),
            Unspecified
        );
    }

    #[test]
    fn a_local_candidate_carries_the_relay_protocol_of_its_server_url() {
        fn base_config(candidate_id: &str) -> CandidateConfig {
            CandidateConfig::default()
                .with_candidate_id(candidate_id.to_owned())
                .with_network("udp".to_owned())
                .with_address("203.0.113.5".to_owned())
                .with_port(50000)
                .with_component(1)
        }
        fn relay(url: &str) -> RTCIceServerTransportProtocol {
            let candidate = CandidateRelayConfig::default()
                .with_base_config(base_config("relay"))
                .with_rel_addr("192.0.2.1".to_owned())
                .with_rel_port(5000)
                .with_url(url.to_owned())
                .new_candidate_relay()
                .unwrap();
            RTCIceCandidate::from(&candidate).relay_protocol
        }
        use RTCIceServerTransportProtocol::*;
        assert_eq!(relay("turns:h:443?transport=tcp"), Tls);
        assert_eq!(relay("turn:h:3478"), Udp);
        assert_eq!(relay("turn:h:3478?transport=tcp"), Tcp);
        assert_eq!(relay("turns:h:5349?transport=udp"), Unspecified);

        let srflx = CandidateServerReflexiveConfig::default()
            .with_base_config(base_config("srflx"))
            .with_rel_addr("192.0.2.1".to_owned())
            .with_rel_port(5000)
            .with_url("turns:h:443?transport=tcp".to_owned())
            .new_candidate_server_reflexive()
            .unwrap();
        assert_eq!(RTCIceCandidate::from(&srflx).relay_protocol, Unspecified);

        let mut host = CandidateHostConfig::default()
            .with_base_config(base_config("host"))
            .new_candidate_host()
            .unwrap();
        host.set_url(Some("turns:h:443?transport=tcp".to_owned()));
        assert_eq!(RTCIceCandidate::from(&host).relay_protocol, Unspecified);
    }
}
