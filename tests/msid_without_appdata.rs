//! RFC 8830 section 2 makes the `a=msid` appdata (the track id) optional and RFC 9429
//! section 5.2.1 tells senders to omit it. A remote section written that way must still
//! produce a receiver track carrying the stream id (webrtc-rs/rtc#339).

use anyhow::Result;
use rtc::interceptor::Registry;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters, RtpCodecKind};
use std::time::Instant;

fn video_peer() -> Result<RTCPeerConnection> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_codec(
        RTCRtpCodecParameters {
            rtp_codec: RTCRtpCodec {
                mime_type: MIME_TYPE_VP8.to_owned(),
                clock_rate: 90000,
                channels: 0,
                sdp_fmtp_line: "".to_owned(),
                rtcp_feedback: vec![],
            },
            payload_type: 96,
        },
        RtpCodecKind::Video,
    )?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(media_engine)
        .with_interceptor_registry(Registry::new())
        .build(Instant::now())?)
}

fn offer(section_lines: &str) -> String {
    format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n\
         a=extmap-allow-mixed\r\na=msid-semantic: WMS\r\n\
         m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=rtcp:9 IN IP4 0.0.0.0\r\n\
         a=ice-ufrag:test\r\na=ice-pwd:testpasswordtestpassword\r\n\
         a=fingerprint:sha-256 00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00\r\n\
         a=setup:actpass\r\na=mid:0\r\na=sendonly\r\na=rtcp-mux\r\na=rtpmap:96 VP8/90000\r\n\
         {section_lines}"
    )
}

/// Applies `sdp` as a remote offer and completes the exchange with a local answer; remote
/// tracks are created when the answer is applied.
fn apply_offer(pc: &mut RTCPeerConnection, sdp: &str) -> Result<()> {
    pc.set_remote_description(
        Instant::now(),
        RTCSessionDescription::offer(sdp.to_owned())?,
    )?;
    let answer = pc.create_answer(None)?;
    pc.set_local_description(Instant::now(), answer)?;
    Ok(())
}

fn remote_track(pc: &mut RTCPeerConnection) -> (String, String, usize) {
    let id = pc.get_receivers().next().expect("a receiver");
    let receiver = pc.rtp_receiver(id).unwrap();
    let track = receiver.track();
    (
        track.stream_id().clone(),
        track.track_id().clone(),
        track.codings().len(),
    )
}

#[test]
fn simulcast_section_without_msid_appdata_gets_a_track() -> Result<()> {
    let mut pc = video_peer()?;
    let sdp = offer(
        "a=msid:stream\r\na=rid:low send\r\na=rid:high send\r\na=simulcast:send low;high\r\n",
    );
    apply_offer(&mut pc, &sdp)?;

    let (stream_id, track_id, codings) = remote_track(&mut pc);
    assert_eq!(stream_id, "stream");
    assert!(!track_id.is_empty(), "receiver must choose a track id");
    assert_eq!(codings, 2, "one coding per RID");
    Ok(())
}

#[test]
fn single_section_without_ssrc_lines_and_msid_appdata_gets_a_track() -> Result<()> {
    let mut pc = video_peer()?;
    apply_offer(&mut pc, &offer("a=msid:stream\r\n"))?;

    let (stream_id, track_id, _) = remote_track(&mut pc);
    assert_eq!(stream_id, "stream");
    assert!(!track_id.is_empty());
    Ok(())
}

#[test]
fn reapplying_the_same_offer_keeps_the_track_identity() -> Result<()> {
    let mut pc = video_peer()?;
    let sdp = offer("a=msid:stream\r\na=rid:low send\r\na=simulcast:send low\r\n");
    apply_offer(&mut pc, &sdp)?;
    let first = remote_track(&mut pc);
    apply_offer(&mut pc, &sdp)?;
    assert_eq!(remote_track(&mut pc), first);
    Ok(())
}
