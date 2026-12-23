//! The numbers in the RTP stream statistics are right: jitter and round trip time in seconds, packets
//! instead of sequence numbers, and only the members that a stream of that kind has
//! (W3C webrtc-stats, RFC 3550 section 6.4.1).

use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use rtc::interceptor::Registry;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::state::RTCPeerConnectionState;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp;
use rtc::rtp_transceiver::RTCRtpSenderId;
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtc::statistics::StatsSelector;
use rtc::statistics::report::{RTCStatsReport, RTCStatsReportEntry};
use rtc::statistics::stats::rtp_stream::received::inbound::RTCInboundRtpStreamStats;
use rtc::statistics::stats::rtp_stream::received::remote_inbound::RTCRemoteInboundRtpStreamStats;
use rtc::statistics::stats::rtp_stream::sent::outbound::RTCOutboundRtpStreamStats;
use std::collections::VecDeque;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

/// How long a datagram of the offerer is on the way. The other direction has no delay.
const DELAY: Duration = Duration::from_millis(60);

async fn peer() -> Result<(RTCPeerConnection, UdpSocket)> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let candidate = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".to_owned())
                .with_address(addr.ip().to_string())
                .with_port(addr.port())
                .with_component(1),
        )
        .new_candidate_host()?;
    pc.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
    Ok((pc, socket))
}

/// Returns whether the connection has been established by one of the events since the last call.
fn receive(pc: &mut RTCPeerConnection, socket: &UdpSocket) -> Result<bool> {
    let mut buf = [0u8; 2048];
    while let Ok((n, peer_addr)) = socket.try_recv_from(&mut buf) {
        pc.handle_read(TaggedBytesMut::new(
            Instant::now(),
            TransportContext::new(socket.local_addr()?, peer_addr, TransportProtocol::UDP),
            BytesMut::from(&buf[..n]),
        ))?;
    }
    let mut is_connected = false;
    while let Some(event) = pc.poll_event() {
        is_connected |= matches!(
            event,
            RTCPeerConnectionEvent::OnConnectionStateChangeEvent(RTCPeerConnectionState::Connected)
        );
    }
    Ok(is_connected)
}

/// The kind, mime type, clock rate and SSRC of the two streams.
const STREAMS: [(RtpCodecKind, &str, u32, u32); 2] = [
    (RtpCodecKind::Audio, "audio/opus", 48_000, 1002),
    (RtpCodecKind::Video, "video/VP8", 90_000, 1001),
];

fn add_track(pc: &mut RTCPeerConnection, stream: usize) -> Result<RTCRtpSenderId> {
    let (kind, mime_type, clock_rate, ssrc) = STREAMS[stream];
    let codec = RTCRtpCodec::default()
        .with_mime_type(mime_type.to_owned())
        .with_clock_rate(clock_rate)
        .with_channels(if kind == RtpCodecKind::Audio { 2 } else { 0 });
    Ok(pc.add_track(MediaStreamTrack::new(
        "stream".to_owned(),
        format!("{kind}-track"),
        format!("{kind}"),
        kind,
        vec![
            RTCRtpEncodingParameters::default()
                .with_rtp_coding_parameters(RTCRtpCodingParameters::default().with_ssrc(ssrc))
                .with_codec(codec),
        ],
    ))?)
}

fn outbound(report: &RTCStatsReport, kind: RtpCodecKind) -> Option<&RTCOutboundRtpStreamStats> {
    report
        .outbound_rtp_streams()
        .find(|s| s.sent_rtp_stream_stats.rtp_stream_stats.kind == kind)
}

fn inbound(report: &RTCStatsReport, kind: RtpCodecKind) -> Option<&RTCInboundRtpStreamStats> {
    report
        .inbound_rtp_streams()
        .find(|s| s.received_rtp_stream_stats.rtp_stream_stats.kind == kind)
}

fn remote_inbound(
    report: &RTCStatsReport,
    kind: RtpCodecKind,
) -> Option<&RTCRemoteInboundRtpStreamStats> {
    let id = outbound(report, kind)?.remote_id.as_deref()?;
    match report.get(id)? {
        RTCStatsReportEntry::RemoteInboundRtp(stream) => Some(stream),
        other => panic!("{id} is {other:?}"),
    }
}

#[tokio::test]
async fn rtp_stream_statistics_are_right() -> Result<()> {
    let (mut offerer, offerer_socket) = peer().await?;
    let (mut answerer, answerer_socket) = peer().await?;
    let senders = [add_track(&mut offerer, 0)?, add_track(&mut offerer, 1)?];

    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(Instant::now(), offer.clone())?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(Instant::now(), answer.clone())?;
    offerer.set_remote_description(Instant::now(), answer)?;

    let mut connected = [false, false];
    let mut on_the_way = VecDeque::new();
    let mut started = None;
    let mut sent = 0u32;
    let until = Instant::now() + Duration::from_secs(20);
    let (offerer_stats, answerer_stats) = loop {
        let now = Instant::now();
        ensure!(now < until, "no measurement");
        if connected == [true, true] {
            let start = *started.get_or_insert(now);
            // Both kinds send every 20 ms.
            while now.duration_since(start) >= Duration::from_millis(20) * sent {
                for (sender, (_, _, clock_rate, ssrc)) in senders.into_iter().zip(STREAMS) {
                    let mut sender = offerer.rtp_sender(sender).context("sender")?;
                    let payload_type =
                        sender.get_parameters().rtp_parameters.codecs[0].payload_type;
                    let header = rtp::header::Header::default()
                        .with_version(2)
                        .with_payload_type(payload_type)
                        // Wraps soon.
                        .with_sequence_number(65_500u16.wrapping_add(sent as u16))
                        .with_timestamp(sent * clock_rate / 50)
                        .with_ssrc(ssrc);
                    let packet = rtp::packet::Packet::new(header, Bytes::from_static(&[0; 32]));
                    sender.write_rtp(now, packet)?;
                }
                sent += 1;
            }
        }

        offerer.handle_timeout(now)?;
        while let Some(msg) = offerer.poll_write() {
            on_the_way.push_back((now + DELAY, msg));
        }
        while let Some((_, msg)) = on_the_way.pop_front_if(|(arrival, _)| *arrival <= now) {
            let to = msg.transport.peer_addr;
            offerer_socket.send_to(&msg.message, to).await?;
        }
        answerer.handle_timeout(now)?;
        while let Some(msg) = answerer.poll_write() {
            let to = msg.transport.peer_addr;
            answerer_socket.send_to(&msg.message, to).await?;
        }
        connected[0] |= receive(&mut offerer, &offerer_socket)?;
        connected[1] |= receive(&mut answerer, &answerer_socket)?;
        while answerer.poll_read().is_some() {}
        while offerer.poll_read().is_some() {}

        let report = offerer.get_stats(Instant::now(), StatsSelector::None);
        let is_measured = STREAMS.into_iter().all(|(kind, ..)| {
            remote_inbound(&report, kind).is_some_and(|remote| {
                remote.round_trip_time_measurements >= Some(2)
                    && remote.received_rtp_stream_stats.packets_received >= Some(100)
            })
        });
        if is_measured {
            break (
                report,
                answerer.get_stats(Instant::now(), StatsSelector::None),
            );
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    };

    for (kind, mime_type, clock_rate, _) in STREAMS {
        let remote = remote_inbound(&offerer_stats, kind).context("remote inbound")?;
        let rtt = remote.round_trip_time.context("round trip time")?;
        assert!((0.055..0.3).contains(&rtt), "{kind}: {rtt} s");
        let total = remote.total_round_trip_time.context("total")?;
        let measurements = remote.round_trip_time_measurements.context("count")?;
        let average = total / measurements as f64;
        assert!((0.055..0.3).contains(&average), "{kind}: {average} s");

        let local = inbound(&answerer_stats, kind).context("inbound")?;
        let theirs = &remote.received_rtp_stream_stats;
        let ours = &local.received_rtp_stream_stats;
        let arrived = ours.packets_received.context("received")?;
        // The report is up to a second old, and then on the way.
        let reported = theirs.packets_received.context("reported")?;
        assert!(
            reported <= arrived && reported + 100 > arrived,
            "{kind}: {reported} packets reported of {arrived}"
        );
        assert_eq!(theirs.packets_lost, Some(0));

        // In timestamp units it is above 1, unless both sides are in perfect step.
        for jitter in [theirs.jitter, ours.jitter] {
            let jitter = jitter.context("jitter")?;
            assert!(jitter < 0.1, "{kind}: {jitter} s");
        }

        let codec_id = ours.rtp_stream_stats.codec_id.as_deref();
        let codec = answerer_stats.get(codec_id.context("codec")?);
        let Some(RTCStatsReportEntry::Codec(codec)) = codec else {
            panic!("no codec: {codec:?}");
        };
        assert_eq!(codec.mime_type.to_lowercase(), mime_type.to_lowercase());
        assert_eq!(codec.clock_rate, Some(clock_rate));
        let transport = answerer_stats.transport().context("transport")?;
        assert_eq!(codec.transport_id, transport.stats.id);

        let is_video = kind == RtpCodecKind::Video;
        assert_eq!(codec.channels.is_none(), is_video);
        let sending = outbound(&offerer_stats, kind).context("outbound")?;
        assert_eq!(
            sending.sent_rtp_stream_stats.packets_sent,
            Some(sent.into())
        );
        assert_eq!(sending.pli_count.is_some(), is_video);
        assert_eq!(sending.encoding_index.is_some(), is_video);
        assert_eq!(local.fir_count.is_some(), is_video);

        // The answerer sends no media, and so no sender report.
        assert!(outbound(&answerer_stats, kind).is_none());
        let id = local.remote_id.as_deref().context("sender report")?;
        let Some(RTCStatsReportEntry::RemoteOutboundRtp(remote)) = answerer_stats.get(id) else {
            panic!("{id} is not in the report");
        };
        let sent_at = remote.remote_timestamp.context("remote timestamp")?;
        let age = remote
            .sent_rtp_stream_stats
            .rtp_stream_stats
            .stats
            .timestamp
            .duration_since_unix_epoch()
            .checked_sub(sent_at.duration_since_unix_epoch())
            .context("a report from the future")?;
        assert!(age >= DELAY && age < Duration::from_secs(5), "{age:?}");
    }
    Ok(())
}
