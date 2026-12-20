//! RFC 9429 §§5.2 and 5.3: stopping a transceiver and holding it have different SDP effects.
use anyhow::Result;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use std::time::Instant;

fn peer() -> Result<RTCPeerConnection> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .build(Instant::now())?)
}

fn exchange(a: &mut RTCPeerConnection, b: &mut RTCPeerConnection) -> Result<RTCSessionDescription> {
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer.clone())?;
    Ok(answer)
}

fn check_rejected_video(sdp: &str, audio: bool) {
    let sections: Vec<_> = sdp.split("\r\nm=").collect();
    assert_eq!(sections.len(), if audio { 3 } else { 2 }, "{sdp}");
    assert!(
        sections[1].starts_with("video 0 UDP/TLS/RTP/SAVPF "),
        "{sdp}"
    );
    assert_eq!(
        sections[1]
            .lines()
            .filter(|l| l.starts_with("a="))
            .collect::<Vec<_>>(),
        ["a=mid:0"]
    );
    let group = sections[0]
        .lines()
        .find(|l| l.starts_with("a=group:BUNDLE"));
    assert_eq!(group, audio.then_some("a=group:BUNDLE 1"));
    if audio {
        assert!(sections[2].starts_with("audio 9 "));
        assert!(sections[2].lines().any(|l| l == "a=mid:1"));
    }
}

#[test]
fn stopped_video_leaves_bundle_and_keeps_its_slot() -> Result<()> {
    for audio in [false, true] {
        let (mut a, mut b) = (peer()?, peer()?);
        let video = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
        if audio {
            a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
        }
        exchange(&mut a, &mut b)?;
        a.rtp_transceiver(video).unwrap().stop()?;
        check_rejected_video(&a.create_offer(None)?.sdp, audio);
    }
    Ok(())
}
