//! Connections whose peers agree on no SRTP profile.
//!
//! RFC 5764 §4.1.1 lets a DTLS server decline SRTP, and data channels do not need it. So, a
//! connection with data channels is established without it, and one with only media fails.
//!
//! The peers exchange datagrams in memory, on a virtual clock.

use anyhow::Result;
use rtc::data_channel::RTCDataChannelInit;
use rtc::dtls::config::DtlsVersion::{self, V1_2, V1_3};
use rtc::dtls::extension::extension_use_srtp::SrtpProtectionProfile::{
    self, Srtp_Aead_Aes_128_Gcm as GCM, Srtp_Aes128_Cm_Hmac_Sha1_80 as SHA1_80,
};
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_SMPTE336M, MediaEngine};
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::state::RTCPeerConnectionState::{self, Connected, Failed};
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters, RtpCodecKind};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    state: RTCPeerConnectionState,
    received: Vec<Vec<u8>>,
}

impl Peer {
    fn new(
        now: Instant,
        port: u16,
        role: RTCDtlsRole,
        version: DtlsVersion,
        profile: SrtpProtectionProfile,
    ) -> Result<Self> {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs()?;
        media_engine.register_codec(
            RTCRtpCodecParameters::default()
                .with_rtp_codec(
                    RTCRtpCodec::default()
                        .with_mime_type(MIME_TYPE_SMPTE336M.to_owned())
                        .with_clock_rate(90000)
                        .with_channels(0),
                )
                .with_payload_type(70),
            RtpCodecKind::Application,
        )?;
        let settings = SettingEngineBuilder::new()
            .with_answering_dtls_role(role)
            .with_dtls_version_range(version, version)
            .with_srtp_protection_profiles(vec![profile]);
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .with_setting_engine(settings.build())
            .build(now)?;
        let host = CandidateHostConfig::default()
            .with_base_config(
                CandidateConfig::default()
                    .with_network("udp".to_owned())
                    .with_address(addr.ip().to_string())
                    .with_port(addr.port())
                    .with_component(1),
            )
            .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        Ok(Self {
            pc,
            addr,
            state: RTCPeerConnectionState::New,
            received: vec![],
        })
    }

    fn poll(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id)) => {
                    let mut channel = self.pc.data_channel(id).expect("it is open");
                    channel.send_text(now, "hello")?;
                }
                RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => self.state = state,
                _ => {}
            }
        }
        while let Some(read) = self.pc.poll_read() {
            if let RTCMessage::DataChannelMessage(_, message) = read.message {
                self.received.push(message.data.to_vec());
            }
        }
        Ok(std::iter::from_fn(|| self.pc.poll_write()).collect())
    }

    fn srtp_cipher(&mut self, now: Instant) -> Option<String> {
        let report = self.pc.get_stats(now, StatsSelector::None);
        let transport = report.transport().expect("transport statistics");
        transport.srtp_cipher.clone()
    }
}

#[derive(Debug, Clone, Copy)]
enum MediaLayout {
    DataOnly,
    AudioOnly,
    DataAndAudio,
    AudioWithRejectedData,
}

use MediaLayout::*;

impl MediaLayout {
    fn has_data(self) -> bool {
        matches!(self, DataOnly | DataAndAudio)
    }
}

struct Case {
    version: DtlsVersion,
    answerer_role: RTCDtlsRole,
    profiles: [SrtpProtectionProfile; 2],
    layout: MediaLayout,
}

/// Runs a connection until both peers have settled: with the data of the other if there is a data
/// channel, or else with a state that is final.
fn run(case: &Case) -> Result<([Peer; 2], Instant)> {
    let mut now = Instant::now();
    let peer = |port, role, profile| Peer::new(now, port, role, case.version, profile);
    let mut offerer = peer(50000, RTCDtlsRole::Auto, case.profiles[0])?;
    let mut answerer = peer(50001, case.answerer_role, case.profiles[1])?;
    if case.layout.has_data() {
        for peer in [&mut offerer, &mut answerer] {
            let init = RTCDataChannelInit::default().with_negotiated(0);
            peer.pc.create_data_channel("data", Some(init))?;
        }
    }
    if !matches!(case.layout, DataOnly) {
        offerer
            .pc
            .add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    }
    if matches!(case.layout, AudioWithRejectedData) {
        offerer.pc.create_data_channel("data", None)?;
    }
    let mut offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    if matches!(case.layout, AudioWithRejectedData) {
        offer = RTCSessionDescription::offer(
            offer.sdp.replace("m=application 9 ", "m=application 0 "),
        )?;
    }
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;

    let mut peers = [offerer, answerer];
    let end = now + Duration::from_secs(20);
    while now < end {
        let mut is_quiet = true;
        for from in 0..2 {
            let source = peers[from].addr;
            for datagram in peers[from].poll(now)? {
                is_quiet = false;
                let to = &mut peers[1 - from];
                let transport = TransportContext::new(to.addr, source, TransportProtocol::UDP);
                let datagram = TaggedBytesMut::new(now, transport, datagram.message);
                to.pc.handle_read(datagram)?;
            }
        }
        let has_settled = |peer: &Peer| match peer.state {
            Connected => !case.layout.has_data() || !peer.received.is_empty(),
            state => state == Failed,
        };
        if peers.iter().all(has_settled) {
            break;
        }
        if is_quiet {
            let timeouts = peers.iter_mut().map(|peer| peer.pc.poll_timeout());
            let Some(next) = timeouts.flatten().min() else {
                break;
            };
            now = now.max(next);
            for peer in &mut peers {
                peer.pc.handle_timeout(now)?;
            }
        }
    }
    Ok((peers, now))
}

fn check(
    profiles: [SrtpProtectionProfile; 2],
    layout: MediaLayout,
    expected: RTCPeerConnectionState,
    cipher: Option<&str>,
) -> Result<()> {
    for version in [V1_2, V1_3] {
        // The answerer is the DTLS client, then the server.
        for answerer_role in [RTCDtlsRole::Client, RTCDtlsRole::Server] {
            let case = Case {
                version,
                answerer_role,
                profiles,
                layout,
            };
            let name = format!("{version:?}, answerer is {answerer_role}, {layout:?}");
            let (mut peers, now) = run(&case)?;
            for peer in &mut peers {
                assert_eq!(peer.state, expected, "{name}");
                assert_eq!(!peer.received.is_empty(), layout.has_data(), "{name}");
                assert_eq!(peer.srtp_cipher(now).as_deref(), cipher, "{name}");
            }
        }
    }
    Ok(())
}

#[test]
fn data_channels_work_without_srtp() -> Result<()> {
    check([GCM, SHA1_80], DataOnly, Connected, None)?;
    // The audio has no keys, but it does not take the data channel with it.
    check([GCM, SHA1_80], DataAndAudio, Connected, None)
}

#[test]
fn a_connection_with_only_media_fails_without_srtp() -> Result<()> {
    check([GCM, SHA1_80], AudioOnly, Failed, None)?;
    check([GCM, SHA1_80], AudioWithRejectedData, Failed, None)
}

#[test]
fn a_shared_profile_is_still_used() -> Result<()> {
    for sections in [DataOnly, DataAndAudio, AudioOnly] {
        check(
            [GCM, GCM],
            sections,
            Connected,
            Some("SRTP_AEAD_AES_128_GCM"),
        )?;
    }
    Ok(())
}

#[test]
fn mixed_media_needs_a_supported_profile_to_offer() -> Result<()> {
    use rtc::dtls::extension::extension_use_srtp::SrtpProtectionProfile::Unsupported;
    use rtc::shared::error::Error;

    let now = Instant::now();
    for kind in [
        RtpCodecKind::Audio,
        RtpCodecKind::Video,
        RtpCodecKind::Application,
    ] {
        let mut offerer = Peer::new(now, 50000, RTCDtlsRole::Auto, V1_3, GCM)?;
        offerer.pc.add_transceiver_from_kind(kind, None)?;
        offerer.pc.create_data_channel("data", None)?;
        let offer = offerer.pc.create_offer(None)?;
        let mut answerer = Peer::new(now, 50001, RTCDtlsRole::Client, V1_3, Unsupported)?;
        let result = answerer.pc.set_remote_description(now, offer.clone());
        assert!(
            matches!(result, Err(Error::Crypto(ref msg)) if msg.contains("supports none")),
            "{kind:?}: {result:?}"
        );

        assert!(answerer.pc.remote_description().is_none());

        let rejected = offer
            .sdp
            .replace("m=audio 9 ", "m=audio 0 ")
            .replace("m=video 9 ", "m=video 0 ")
            .replace("m=application 9 UDP/TLS/RTP", "m=application 0 UDP/TLS/RTP");
        answerer
            .pc
            .set_remote_description(now, RTCSessionDescription::offer(rejected)?)?;
        answerer
            .pc
            .set_remote_description(now, RTCSessionDescription::rollback(None)?)?;
        let retry = answerer.pc.set_remote_description(now, offer);
        assert!(
            matches!(retry, Err(Error::Crypto(ref msg)) if msg.contains("supports none")),
            "{kind:?}: {retry:?}"
        );
    }
    Ok(())
}
