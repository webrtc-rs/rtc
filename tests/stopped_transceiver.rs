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

#[test]
fn directionless_rejection_survives_answer_and_next_offer() -> Result<()> {
    for audio in [true, false] {
        let (mut a, mut b) = (peer()?, peer()?);
        let video = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
        if audio {
            a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
        }
        exchange(&mut a, &mut b)?;
        a.rtp_transceiver(video).unwrap().stop()?;
        check_rejected_video(&exchange(&mut a, &mut b)?.sdp, audio);
        check_rejected_video(&b.create_offer(None)?.sdp, audio);
        check_rejected_video(&a.create_offer(None)?.sdp, audio);
    }
    Ok(())
}

#[test]
fn rejected_first_section_needs_no_existing_transceiver() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    let offer = a.create_offer(None)?;
    let (session, media) = offer.sdp.split_once("m=video").unwrap();
    let (_, audio) = media.split_once("m=audio").unwrap();
    let sdp = format!(
        "{}m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\nm=audio{}",
        session.replace("BUNDLE 0 1", "BUNDLE 1"),
        audio
    );
    b.set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp)?)?;
    let answer = b.create_answer(None)?;
    check_rejected_video(&answer.sdp, true);
    b.set_local_description(Instant::now(), answer)?;
    Ok(())
}

#[test]
fn bundle_only_zero_port_still_offers_media() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let offer = a.create_offer(None)?;
    let sdp = offer
        .sdp
        .replace("m=video 9 ", "m=video 0 ")
        .replace("a=mid:1\r\n", "a=mid:1\r\na=bundle-only\r\n");
    b.set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp)?)?;
    let answer = b.create_answer(None)?;
    assert!(answer.sdp.contains("m=video 9 "));
    assert!(answer.sdp.contains("a=group:BUNDLE 0 1\r\n"));
    Ok(())
}

#[test]
fn unassociated_stops_do_not_create_sections() -> Result<()> {
    for renegotiate in [false, true] {
        let (mut a, mut b) = (peer()?, peer()?);
        if renegotiate {
            a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
            exchange(&mut a, &mut b)?;
        }
        let video = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
        a.rtp_transceiver(video).unwrap().stop()?;
        let offer = a.create_offer(None)?;
        assert!(!offer.sdp.contains("m=video"));
        assert!(a.rtp_transceiver(video).unwrap().mid().is_none());
        assert_eq!(offer.sdp.contains("m=audio"), renegotiate);
    }
    Ok(())
}

#[test]
fn a_new_transceiver_recycles_only_a_previously_rejected_slot() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    let old = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let kept = a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    exchange(&mut a, &mut b)?;
    a.rtp_transceiver(old).unwrap().stop()?;
    exchange(&mut a, &mut b)?;
    assert_eq!(a.get_transceivers().collect::<Vec<_>>(), [kept]);
    assert!(a.rtp_transceiver(kept).is_some());
    let new = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    a.create_data_channel("chat", None)?;
    let answer = exchange(&mut a, &mut b)?;
    assert_eq!(a.rtp_transceiver(new).unwrap().mid(), Some("2"));
    for sdp in [
        answer.sdp,
        a.create_offer(None)?.sdp,
        b.create_offer(None)?.sdp,
    ] {
        let sections: Vec<_> = sdp.split("\r\nm=").collect();
        assert_eq!(sections.len(), 4, "{sdp}");
        assert!(sections[3].starts_with("application ") && sections[3].contains("a=mid:3"));
        assert!(sections[1].starts_with("video 9 ") && sections[1].contains("a=mid:2"));
        assert!(sections[2].starts_with("audio 9 ") && sections[2].contains("a=mid:1"));
        assert!(!sdp.contains("a=mid:0"));
    }
    Ok(())
}

fn negotiation_events(pc: &mut RTCPeerConnection) -> usize {
    use rtc::peer_connection::event::RTCPeerConnectionEvent;
    use rtc::sansio::Protocol;
    std::iter::from_fn(|| pc.poll_event())
        .filter(|e| matches!(e, RTCPeerConnectionEvent::OnNegotiationNeededEvent))
        .count()
}

#[test]
fn local_stop_requests_one_negotiation_and_settles_after_rejection() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    let video = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    exchange(&mut a, &mut b)?;
    negotiation_events(&mut a);
    negotiation_events(&mut b);
    a.rtp_transceiver(video).unwrap().stop()?;
    a.rtp_transceiver(video).unwrap().stop()?;
    assert_eq!(negotiation_events(&mut a), 1);
    exchange(&mut a, &mut b)?;
    assert_eq!(negotiation_events(&mut a), 0);
    assert_eq!(negotiation_events(&mut b), 0);
    assert_eq!(a.get_transceivers().count(), 0);
    assert_eq!(b.get_transceivers().count(), 0);
    assert!(a.rtp_transceiver(video).is_none());
    Ok(())
}

#[test]
fn local_stop_during_remote_offer_waits_for_our_next_offer() -> Result<()> {
    use rtc::media_stream::MediaStreamTrack;
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(MediaStreamTrack::new(
        "stream".into(),
        "track".into(),
        "label".into(),
        RtpCodecKind::Video,
        vec![],
    ))?;
    let video = b.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    exchange(&mut a, &mut b)?;
    negotiation_events(&mut b);
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    b.rtp_transceiver(video).unwrap().stop()?;
    assert_eq!(negotiation_events(&mut b), 0);
    let answer = b.create_answer(None)?;
    assert!(answer.sdp.contains("m=video 9 ") && answer.sdp.contains("a=recvonly"));
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;
    assert_eq!(negotiation_events(&mut b), 1);
    check_rejected_video(&exchange(&mut b, &mut a)?.sdp, false);
    assert_eq!(negotiation_events(&mut b), 0);
    Ok(())
}

#[test]
fn stopping_bundle_tag_moves_candidates_to_surviving_audio() -> Result<()> {
    use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
    let (mut a, mut b) = (peer()?, peer()?);
    let video = a.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let audio = a.add_transceiver_from_kind(RtpCodecKind::Audio, None)?;
    let candidate = CandidateHostConfig::default()
        .with_base_config(
            CandidateConfig::default()
                .with_network("udp".into())
                .with_address("192.0.2.1".into())
                .with_port(5555)
                .with_component(1),
        )
        .new_candidate_host()?;
    a.add_local_candidate(RTCIceCandidate::from(&candidate).to_json()?)?;
    exchange(&mut a, &mut b)?;
    a.rtp_transceiver(video).unwrap().stop()?;
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    for sdp in [&offer.sdp, &a.local_description().unwrap().sdp] {
        check_rejected_video(sdp, true);
        assert!(
            sdp.split_once("m=audio")
                .unwrap()
                .1
                .contains("a=candidate:")
        );
    }
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;
    assert_eq!(a.get_transceivers().collect::<Vec<_>>(), [audio]);
    assert!(!a.rtp_transceiver(audio).unwrap().stopped());
    Ok(())
}

#[test]
fn stopping_a_sender_removes_its_msid_and_does_not_reoffer_it() -> Result<()> {
    use rtc::media_stream::MediaStreamTrack;
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(MediaStreamTrack::new(
        "stream".into(),
        "track".into(),
        "label".into(),
        RtpCodecKind::Video,
        vec![],
    ))?;
    let video = a.get_transceivers().next().unwrap();
    exchange(&mut a, &mut b)?;
    assert!(
        a.current_local_description()
            .unwrap()
            .sdp
            .contains("a=msid:")
    );
    a.rtp_transceiver(video).unwrap().stop()?;
    check_rejected_video(&a.create_offer(None)?.sdp, false);
    exchange(&mut a, &mut b)?;
    assert!(a.get_senders().next().is_none());
    assert!(b.get_receivers().next().is_none());
    check_rejected_video(&a.create_offer(None)?.sdp, false);
    Ok(())
}
