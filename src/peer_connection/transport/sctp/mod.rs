use crate::peer_connection::configuration::setting_engine::{SctpMaxMessageSize, SctpSnapMode};
use crate::peer_connection::transport::RTCTransportId;
use crate::peer_connection::transport::dtls::role::RTCDtlsRole;
use crate::peer_connection::transport::sctp::capabilities::SCTPTransportCapabilities;
use crate::peer_connection::transport::sctp::snap::{SctpStart, SnapNegotiation};
use crate::peer_connection::transport::sctp::state::RTCSctpTransportState;
use log::debug;
use sctp::{Association, AssociationHandle, ClientConfig};
use shared::error::{Error, Result};
use shared::{TransportContext, TransportProtocol};
use std::collections::HashMap;
use std::time::Instant;

pub(crate) mod capabilities;
pub(crate) mod snap;
pub(crate) mod state;

/// The stream-count ceiling used when no negotiated value is available yet.
///
/// Not the spec's `maxChannels` — that is the negotiated minimum, reported by
/// [`SctpTransport::max_channels`]. This is only the "no constraint known" fallback.
pub(crate) const SCTP_MAX_CHANNELS: u16 = u16::MAX;

/// SCTPTransport provides details about the SCTP transport.
///
/// Not `Default`: `id` and `dtls_transport_id` identify *this* connection's transports, and a
/// default-constructed id would compare equal across connections — the one thing
/// [`RTCTransportId`] must never do. Nothing constructed one this way.
pub(crate) struct SctpTransport {
    pub(crate) id: RTCTransportId,
    pub(crate) dtls_transport_id: RTCTransportId,

    pub(crate) sctp_endpoint: Option<::sctp::Endpoint>,
    pub(crate) sctp_transport_config: Option<::sctp::TransportConfig>,
    pub(crate) sctp_associations: HashMap<AssociationHandle, Association>,

    // Whether SCTP has removed an association that closed. A closed association is removed as
    // soon as it drains, so with none left this tells W3C "closed" apart from "connecting".
    pub(crate) association_removed: bool,

    // SCTPTransportState doesn't have an enum to distinguish between New/Connecting
    // so we need a dedicated field
    pub(crate) is_started: bool,

    // The *configured* ceiling from SettingEngine — an input to the negotiation below, not the
    // value W3C `maxMessageSize` reports. See `negotiated_max_message_size`.
    pub(crate) max_message_size: SctpMaxMessageSize,

    // The negotiated [[MaxMessageSize]] slot: the result of reconciling the configured ceiling
    // above with the peer's `max-message-size` SDP attribute, computed once in `start()`.
    // `None` before the association has been negotiated.
    pub(crate) negotiated_max_message_size: Option<u32>,

    // Optional override for the SCTP receive-buffer size (a_rwnd flow-control window),
    // in bytes. None uses the sctp crate default (INITIAL_RECV_BUF_SIZE, 1 MiB).
    pub(crate) max_receive_buffer_size: Option<u32>,

    // Optional override for the outbound SCTP DATA-packet budget, applied to the endpoint's
    // `EndpointConfig` in `start()`. None uses the sctp crate default (INITIAL_MTU, 1191).
    pub(crate) mtu: Option<u32>,

    // Streams share the bytes sent by weight (RFC 8260 section 3.6), off by default.
    pub(crate) weighted_fair_queueing: bool,

    // Whether the association starts from INITs exchanged in SDP instead of a handshake.
    pub(crate) snap: SnapNegotiation,
    // Optional cap on the inbound streams the association accepts. None uses the sctp crate
    // default (65535).
    pub(crate) max_inbound_streams: Option<u16>,

    // Time-based loss detection with the undo of a needless cut (RFC 8985), off by default.
    pub(crate) rack_tlp: bool,
    // Bounds of the retransmission timeout. None uses the sctp crate default (RFC 9260).
    pub(crate) rto: Option<::sctp::RtoConfig>,

    pub(crate) internal_buffer: Vec<u8>,
}

impl SctpTransport {
    pub(crate) fn new(
        max_message_size: SctpMaxMessageSize,
        max_receive_buffer_size: Option<u32>,
        mtu: Option<u32>,
        id: RTCTransportId,
        dtls_transport_id: RTCTransportId,
    ) -> Self {
        Self {
            id,
            dtls_transport_id,
            sctp_endpoint: None,
            sctp_transport_config: None,
            sctp_associations: HashMap::new(),
            association_removed: false,

            is_started: false,
            max_message_size,
            negotiated_max_message_size: None,
            max_receive_buffer_size,
            mtu,
            weighted_fair_queueing: false,
            snap: SnapNegotiation::Disabled,
            max_inbound_streams: None,

            rack_tlp: false,
            rto: None,
            internal_buffer: vec![],
        }
    }

    /// Chooses whether descriptions carry this transport's INIT. See [`SctpSnapMode`].
    pub(crate) fn with_snap(mut self, mode: SctpSnapMode) -> Self {
        self.snap = SnapNegotiation::new(mode, &self.unnegotiated_transport_config());
        self
    }

    /// Schedules the association `start()` builds by weighted fair queueing.
    pub(crate) fn with_weighted_fair_queueing(mut self, enabled: bool) -> Self {
        self.weighted_fair_queueing = enabled;
        self
    }

    /// Caps the inbound streams of the association: the Number of Inbound Streams its INIT or
    /// INIT ACK advertises, whether that INIT goes in `a=sctp-init` or on the wire.
    pub(crate) fn with_max_inbound_streams(mut self, streams: Option<u16>) -> Self {
        self.max_inbound_streams = streams;
        // `with_snap` writes the INIT to advertise when SNAP is chosen. Should SNAP have been
        // chosen first, write it again, so the order of the two calls does not matter.
        if self.snap.is_enabled() {
            self.snap =
                SnapNegotiation::new(SctpSnapMode::Enabled, &self.unnegotiated_transport_config());
        }
        self
    }

    /// Turns on time-based loss detection for the association `start()` builds.
    pub(crate) fn with_rack_tlp(mut self, enabled: bool) -> Self {
        self.rack_tlp = enabled;
        self
    }

    /// Sets the retransmission timeout bounds of the association `start()` builds.
    pub(crate) fn with_rto(mut self, rto: Option<::sctp::RtoConfig>) -> Self {
        self.rto = rto;
        self
    }

    pub(crate) fn calc_message_size(remote_max_message_size: u32, can_send_size: u32) -> u32 {
        if remote_max_message_size == 0 && can_send_size == 0 {
            u32::MAX
        } else if remote_max_message_size == 0 {
            can_send_size
        } else if can_send_size == 0 || can_send_size > remote_max_message_size {
            remote_max_message_size
        } else {
            can_send_size
        }
    }

    /// The single association this transport carries, if one has been created.
    ///
    /// `sctp_associations` is a map because the endpoint API is written for the general case, but
    /// a peer connection negotiates exactly one SCTP association.
    fn association(&self) -> Option<&Association> {
        self.sctp_associations.values().next()
    }

    /// Whether `handle` names an association that is established and not closed, so a stream
    /// opened on it now reaches the peer.
    ///
    /// The data channel handler's cached handle can name an association SCTP has since closed
    /// or removed while DTLS stayed up (an ABORT, or retransmissions running out), and the slab
    /// of associations reuses a removed handle for the next one, which may still be coming up.
    pub(crate) fn is_association_connected(&self, handle: usize) -> bool {
        self.sctp_associations
            .get(&AssociationHandle::new(handle))
            .is_some_and(|association| !association.is_handshaking() && !association.is_closed())
    }

    /// W3C `SctpTransport.state`.
    ///
    /// Derived from the association rather than tracked separately: the previous `state` field was
    /// assigned once at construction and never updated or read, so any getter over it would have
    /// reported `Connecting` for the lifetime of the connection. An association that closed is
    /// removed once it drains, and the transport stays "closed" after it.
    pub(crate) fn state(&self) -> RTCSctpTransportState {
        match self.association() {
            None if self.association_removed => RTCSctpTransportState::Closed,
            None => RTCSctpTransportState::Connecting,
            Some(association) if association.is_closed() => RTCSctpTransportState::Closed,
            Some(association) if association.is_handshaking() => RTCSctpTransportState::Connecting,
            Some(_) => RTCSctpTransportState::Connected,
        }
    }

    /// W3C `SctpTransport.maxMessageSize`, in bytes.
    ///
    /// `None` until the association has been negotiated, at which point it is the reconciliation of
    /// this endpoint's configured ceiling with the peer's `max-message-size` SDP attribute
    /// ([RFC 8841 §6]).
    ///
    /// Always finite. The spec types the attribute `unrestricted double` so that an
    /// implementation with no limit can report positive infinity; this one always has a limit,
    /// because the value also sizes a real allocation — see `start()`.
    ///
    /// [RFC 8841 §6]: https://datatracker.ietf.org/doc/html/rfc8841#section-6
    pub(crate) fn max_message_size(&self) -> Option<u32> {
        self.negotiated_max_message_size
    }

    /// W3C `SctpTransport.maxChannels`: the minimum of the negotiated inbound and outbound
    /// stream counts.
    ///
    /// `None` until the association reaches the connected state, matching the spec's "this
    /// attribute's value will be null until the SCTP transport goes into the `connected` state".
    pub(crate) fn max_channels(&self) -> Option<u16> {
        self.association()?.negotiated_max_streams()
    }

    /// The transport config before the remote description is known: what this side sets on
    /// its own, which both the advertised INIT and the config `start()` completes begin from.
    fn unnegotiated_transport_config(&self) -> ::sctp::TransportConfig {
        let mut config = ::sctp::TransportConfig::default();
        if let Some(recv_buf) = self.max_receive_buffer_size {
            config = config.with_max_receive_buffer_size(recv_buf);
        }
        if let Some(streams) = self.max_inbound_streams {
            config = config.with_max_num_inbound_streams(streams);
        }
        config
    }

    /// Creates the association both descriptions agreed to start without a handshake, if the
    /// transport was started on that agreement and has not created it yet, so the caller may
    /// ask on every occasion that proves DTLS is up.
    ///
    /// The association is born established with its `Connected` event queued first, so the
    /// handler's next poll of the associations announces it ahead of any data.
    pub(crate) fn establish_snap_association(&mut self) {
        let Some(agreed) = self.snap.take_agreed_inits() else {
            return;
        };
        let (handle, association) = self
            .sctp_endpoint
            .as_mut()
            .expect("start() creates the endpoint before it agrees on the exchanged INITs")
            .connect_with_snap(
                ClientConfig::new(agreed.config),
                TransportContext::default().peer_addr,
                agreed.local,
                &agreed.remote,
            )
            .expect(
                "the endpoint start() created for exchanged INITs is fresh and holds no \
                 other association, so the advertised tag is free, and the placeholder \
                 remote address has a nonzero port",
            );
        self.sctp_associations.insert(handle, association);
    }

    /// Starts the association of the DTLS client, which initiates SCTP, if the transport was
    /// started in that role and has not started it yet.
    pub(crate) fn start_client_association(&mut self, now: Instant) -> Result<()> {
        let Some(config) = self.sctp_transport_config.take() else {
            return Ok(());
        };
        let endpoint = self
            .sctp_endpoint
            .as_mut()
            .ok_or(Error::ErrSCTPNotEstablished)?;
        let (handle, association) = endpoint
            .connect(
                now,
                ClientConfig::new(config),
                TransportContext::default().peer_addr,
            )
            .map_err(|e| Error::Other(e.to_string()))?;
        debug!("sctp endpoint initiates connection for dtls client role");
        self.sctp_associations.insert(handle, association);
        Ok(())
    }

    /// Start the SCTPTransport. Since both local and remote parties must mutually
    /// create an SCTPTransport, SCTP SO (Simultaneous Open) is used to establish
    /// a connection over SCTP.
    pub(crate) fn start(
        &mut self,
        dtls_role: RTCDtlsRole,
        remote_caps: SCTPTransportCapabilities,
        local_port: u16,
        remote_port: u16,
    ) -> Result<()> {
        if self.is_started {
            return Ok(());
        }
        self.is_started = true;

        // W3C §6.1.1.2 defines `canSendSize` as what this endpoint can actually send, and allows
        // 0 only when the implementation "can handle messages of any size". This one cannot: the
        // working buffer below is a real allocation, so the ceiling is `MAX_MESSAGE_SIZE`. A
        // configured 0 therefore resolves to that ceiling rather than to "unlimited".
        //
        // Without this, `calc_message_size(0, 0)` yields `u32::MAX` and the two lines below try to
        // allocate a 4 GiB buffer and configure an unbounded message size — an OOM waiting for the
        // first peer that advertises no limit. Reporting `u32::MAX` while enforcing something far
        // smaller would be worse than either: `maxMessageSize` is a promise to the application
        // about what it may pass to `send()`, so the value reported and the value enforced have to
        // be the same one.
        let can_send_size = match self.max_message_size.as_usize() as u32 {
            0 => SctpMaxMessageSize::MAX_MESSAGE_SIZE,
            configured => configured,
        };
        let max_message_size =
            SctpTransport::calc_message_size(remote_caps.max_message_size, can_send_size);

        // This is the spec's [[MaxMessageSize]] slot. It was previously computed here, used to size
        // the buffer and the transport config, and then discarded, which left nothing for
        // `maxMessageSize` to report.
        self.negotiated_max_message_size = Some(max_message_size);
        self.internal_buffer.resize(max_message_size as usize, 0u8);

        let mut sctp_endpoint_config = ::sctp::EndpointConfig::default();
        if let Some(mtu) = self.mtu {
            sctp_endpoint_config.max_payload_size(::sctp::max_payload_size_for_mtu(mtu));
        }
        let scheduler = if self.weighted_fair_queueing {
            ::sctp::StreamScheduler::WeightedFairQueueing
        } else {
            ::sctp::StreamScheduler::FirstComeFirstServed
        };
        let mut sctp_transport_config = self
            .unnegotiated_transport_config()
            .with_max_message_size(max_message_size)
            .with_sctp_port(local_port)
            .with_remote_sctp_port(remote_port)
            .with_stream_scheduler(scheduler)
            .with_data_channel_buffer_accounting(true)
            .with_rack_tlp(self.rack_tlp);
        if let Some(rto) = self.rto {
            sctp_transport_config = sctp_transport_config.with_rto(rto);
        }

        let server_config = match self.snap.on_transport_start(sctp_transport_config) {
            // Neither DTLS role waits for an INIT or sends one: each side creates its
            // association itself once DTLS is up.
            SctpStart::ExchangedInits => None,
            SctpStart::Handshake(config) if dtls_role == RTCDtlsRole::Client => {
                self.sctp_transport_config = Some(config);
                None
            }
            SctpStart::Handshake(config) => Some(::sctp::ServerConfig::new(config).into()),
        };
        self.sctp_endpoint = Some(::sctp::Endpoint::new(
            TransportContext::default().local_addr, // placeholder; rewritten per-transmit by the ICE handler
            TransportProtocol::UDP, // placeholder; rewritten per-transmit by the ICE handler
            sctp_endpoint_config.into(),
            server_config,
        ));

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use crate::peer_connection::transport::{RTCTransportId, TransportKind};

    /// A fixed nonce keeps test ids deterministic while still distinguishing the kinds.
    fn test_transport_id(kind: TransportKind) -> RTCTransportId {
        RTCTransportId::new(0xabcd_ef01_2345_6789, kind)
    }
    use super::*;

    fn started_transport(
        configured: SctpMaxMessageSize,
        remote_max_message_size: u32,
    ) -> SctpTransport {
        let mut transport = SctpTransport::new(
            configured,
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: remote_max_message_size,
                },
                5000,
                5000,
            )
            .expect("start");
        transport
    }

    // `maxMessageSize` is the *negotiated* value, not the configured ceiling. Configure 64 KiB
    // and have the peer advertise 16 KiB: reporting the configured value would answer 65536.
    #[test]
    fn max_message_size_reports_the_negotiated_value_not_the_configured_one() {
        let transport = started_transport(SctpMaxMessageSize::Bounded(65536), 16384);
        assert_eq!(Some(16384), transport.max_message_size());
    }

    // The reverse direction, so the test cannot pass by simply echoing the remote's number.
    #[test]
    fn max_message_size_takes_the_smaller_of_the_two_limits() {
        let transport = started_transport(SctpMaxMessageSize::Bounded(16384), 65536);
        assert_eq!(Some(16384), transport.max_message_size());
    }

    // Neither side names a limit. This implementation still has one — the working buffer is a
    // real allocation — so `canSendSize` resolves to `MAX_MESSAGE_SIZE` rather than to
    // "unlimited" (W3C §6.1.1.2 allows 0 only for an implementation that can handle any size).
    // Reporting `u32::MAX` here would promise the application 4 GiB messages and then allocate a
    // 256 KiB buffer.
    #[test]
    fn no_limit_on_either_side_resolves_to_the_implementation_ceiling() {
        let transport = started_transport(SctpMaxMessageSize::Bounded(0), 0);
        assert_eq!(
            Some(SctpMaxMessageSize::MAX_MESSAGE_SIZE),
            transport.max_message_size()
        );
        assert_eq!(
            SctpMaxMessageSize::MAX_MESSAGE_SIZE as usize,
            transport.internal_buffer.len(),
            "the reported size and the buffer actually allocated must be the same number"
        );
    }

    #[test]
    fn max_message_size_is_none_before_start() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        assert_eq!(None, transport.max_message_size());
    }

    // No association yet: the spec's initial state, and nothing to report for maxChannels.
    #[test]
    fn state_and_max_channels_before_any_association() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        assert_eq!(RTCSctpTransportState::Connecting, transport.state());
        assert_eq!(None, transport.max_channels());
    }

    // A default `Association` is in `AssociationState::Closed`, so the transport must report
    // Closed rather than the Connecting it was constructed with. This is the case the old
    // never-updated `state` field got wrong.
    #[test]
    fn state_follows_a_closed_association() {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .sctp_associations
            .insert(AssociationHandle::new(0), Association::default());
        assert_eq!(RTCSctpTransportState::Closed, transport.state());
        assert_eq!(
            None,
            transport.max_channels(),
            "a closed association negotiated nothing"
        );
    }

    // Starting a Client transport stores the built TransportConfig on the struct, so we
    // can assert the configured (or default) receive-buffer size flowed through `start()`.
    #[test]
    fn start_applies_configured_receive_buffer_size() {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            Some(200_000),
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        assert_eq!(
            transport
                .sctp_transport_config
                .expect("client transport config")
                .max_receive_buffer_size(),
            200_000
        );
    }

    // The INIT is written before `start()` builds the transport's config, so the setting has
    // to reach it on its own.
    #[test]
    fn the_advertised_init_carries_the_configured_receive_buffer_size() {
        use crate::peer_connection::sdp::DescriptionRole;
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;

        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            Some(200_000),
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        )
        .with_snap(SctpSnapMode::Enabled);

        let attribute = transport
            .snap
            .local_sctp_init(DescriptionRole::Offer)
            .expect("an offer advertises an INIT");

        let chunk = STANDARD.decode(attribute.into_value()).expect("base64");
        // RFC 9260 section 3.3.2: a_rwnd follows the chunk header and the initiate tag.
        assert_eq!(chunk[8..12], 200_000u32.to_be_bytes());
    }

    #[test]
    fn the_advertised_init_carries_the_inbound_stream_cap_in_either_order() {
        use crate::peer_connection::sdp::DescriptionRole;
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;

        let new_transport = || {
            SctpTransport::new(
                SctpMaxMessageSize::default(),
                None,
                None,
                test_transport_id(TransportKind::Sctp),
                test_transport_id(TransportKind::Dtls),
            )
        };
        for (order, transport) in [
            (
                "cap, then SNAP",
                new_transport()
                    .with_max_inbound_streams(Some(256))
                    .with_snap(SctpSnapMode::Enabled),
            ),
            (
                "SNAP, then cap",
                new_transport()
                    .with_snap(SctpSnapMode::Enabled)
                    .with_max_inbound_streams(Some(256)),
            ),
        ] {
            let attribute = transport
                .snap
                .local_sctp_init(DescriptionRole::Offer)
                .expect("an offer advertises an INIT");
            let chunk = STANDARD.decode(attribute.into_value()).expect("base64");
            // RFC 9260 section 3.3.2: after the chunk header, the initiate tag and a_rwnd come
            // the Number of Outbound Streams and the Number of Inbound Streams.
            assert_eq!(chunk[12..14], 65535u16.to_be_bytes(), "{order}: OS");
            assert_eq!(chunk[14..16], 256u16.to_be_bytes(), "{order}: MIS");
        }
    }

    #[test]
    fn start_without_override_uses_default_receive_buffer_size() {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        // `None` keeps the sctp crate default (INITIAL_RECV_BUF_SIZE = 1 MiB).
        assert_eq!(
            transport
                .sctp_transport_config
                .expect("client transport config")
                .max_receive_buffer_size(),
            1024 * 1024
        );
    }

    // Starting a Client transport builds the endpoint from an `EndpointConfig`, so we can
    // assert the configured MTU flowed through `start()` as the derived payload budget:
    // mtu minus the common and DATA chunk headers, rounded down to the 4-byte boundary.
    #[test]
    fn start_applies_configured_mtu() {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            Some(1500),
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        assert_eq!(
            transport
                .sctp_endpoint
                .expect("client endpoint")
                .endpoint_config()
                .get_max_payload_size(),
            (1500 - (12 + 16)) & !3
        );
    }

    fn scheduler_after_start(transport: SctpTransport) -> ::sctp::StreamScheduler {
        let mut transport = transport;
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        transport
            .sctp_transport_config
            .expect("client transport config")
            .stream_scheduler()
    }

    #[test]
    fn start_applies_weighted_fair_queueing_when_asked() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        )
        .with_weighted_fair_queueing(true);
        assert_eq!(
            ::sctp::StreamScheduler::WeightedFairQueueing,
            scheduler_after_start(transport)
        );
    }

    #[test]
    fn start_caps_inbound_streams_when_asked() {
        let mut transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        )
        .with_max_inbound_streams(Some(256));
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        let config = transport
            .sctp_transport_config
            .expect("client transport config");
        assert_eq!(256, config.max_num_inbound_streams());
    }

    #[test]
    fn start_keeps_first_come_first_served_by_default() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        assert_eq!(
            ::sctp::StreamScheduler::FirstComeFirstServed,
            scheduler_after_start(transport)
        );
    }

    fn rack_tlp_after_start(transport: SctpTransport, role: RTCDtlsRole) -> bool {
        let mut transport = transport;
        transport
            .start(
                role,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        transport
            .sctp_transport_config
            .expect("client transport config")
            .rack_tlp()
    }

    fn rto_after_start(transport: SctpTransport) -> ::sctp::RtoConfig {
        let mut transport = transport;
        transport
            .start(
                RTCDtlsRole::Client,
                SCTPTransportCapabilities {
                    max_message_size: 0,
                },
                5000,
                5000,
            )
            .expect("start");
        transport
            .sctp_transport_config
            .expect("client transport config")
            .rto()
    }

    /// rtc#402: `start()` builds the association with the configured RTO bounds, and with the
    /// RFC 9260 defaults when none are set.
    #[test]
    fn start_applies_the_rto_bounds() {
        let new = || {
            SctpTransport::new(
                SctpMaxMessageSize::default(),
                None,
                None,
                test_transport_id(TransportKind::Sctp),
                test_transport_id(TransportKind::Dtls),
            )
        };
        let rto = ::sctp::RtoConfig::new(
            std::time::Duration::from_millis(500),
            std::time::Duration::from_millis(400),
            std::time::Duration::from_secs(3),
        );
        assert_eq!(rto, rto_after_start(new().with_rto(Some(rto))));
        assert_eq!(
            ::sctp::RtoConfig::default(),
            rto_after_start(new().with_rto(None))
        );
    }

    #[test]
    fn start_applies_rack_tlp_when_asked() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        )
        .with_rack_tlp(true);
        assert!(rack_tlp_after_start(transport, RTCDtlsRole::Client));
    }

    #[test]
    fn start_leaves_rack_tlp_off_by_default() {
        let transport = SctpTransport::new(
            SctpMaxMessageSize::default(),
            None,
            None,
            test_transport_id(TransportKind::Sctp),
            test_transport_id(TransportKind::Dtls),
        );
        assert!(!rack_tlp_after_start(transport, RTCDtlsRole::Client));
    }
}
