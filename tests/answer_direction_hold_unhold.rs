//! Answer-direction intersection and reversible hold.
//!
//! RFC 9429 (JSEP), section 5.3.1: an answer must not exceed what the remote
//! offered — its direction is the transceiver's local preference intersected
//! with the reverse of the offered direction. Writing the local preference
//! verbatim answers `sendrecv` to a `sendonly` offer (a hold), and if a
//! remote offer is answered with `inactive` there is no way back once the
//! transceiver's preference has been clobbered.
//!
//! This test walks a full hold/unhold cycle driven by the remote side:
//! sendrecv → sendonly (hold) → inactive (hold) → sendrecv (unhold), and
//! asserts the answer direction, the negotiated `current_direction`, and that
//! the local preference survives it all.

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::RTCPeerConnectionBuilder;
use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtc::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use sansio::Protocol;
use std::time::Instant;

fn new_video_track(stream_id: &str, track_id: &str) -> MediaStreamTrack {
    MediaStreamTrack::new(
        stream_id.to_owned(),
        track_id.to_owned(),
        format!("track-{}", track_id),
        RtpCodecKind::Video,
        vec![],
    )
}

/// Run one full offer/answer exchange from `offerer` to `answerer`, returning
/// the generated answer.
fn negotiate(
    offerer: &mut rtc::peer_connection::RTCPeerConnection,
    answerer: &mut rtc::peer_connection::RTCPeerConnection,
) -> Result<RTCSessionDescription, Box<dyn std::error::Error>> {
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(Instant::now(), offer.clone())?;
    answerer.set_remote_description(Instant::now(), offer)?;

    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(Instant::now(), answer.clone())?;
    offerer.set_remote_description(Instant::now(), answer.clone())?;
    Ok(answer)
}

/// Returns the direction attribute of the video m= section in `sdp`.
fn video_direction(sdp: &str) -> RTCRtpTransceiverDirection {
    let mut in_video = false;
    for line in sdp.lines() {
        if let Some(media) = line.strip_prefix("m=") {
            in_video = media.starts_with("video");
        } else if in_video {
            match line {
                "a=sendrecv" => return RTCRtpTransceiverDirection::Sendrecv,
                "a=sendonly" => return RTCRtpTransceiverDirection::Sendonly,
                "a=recvonly" => return RTCRtpTransceiverDirection::Recvonly,
                "a=inactive" => return RTCRtpTransceiverDirection::Inactive,
                _ => {}
            }
        }
    }
    panic!("no direction attribute on the video m= section:\n{sdp}");
}

/// Drain queued events, returning how many were negotiation-needed.
fn count_negotiation_needed(pc: &mut rtc::peer_connection::RTCPeerConnection) -> usize {
    let mut count = 0;
    while let Some(event) = pc.poll_event() {
        if matches!(event, RTCPeerConnectionEvent::OnNegotiationNeededEvent) {
            count += 1;
        }
    }
    count
}

#[test]
fn test_answer_direction_follows_remote_offer() -> Result<(), Box<dyn std::error::Error>> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let me2 = me.clone();

    let mut remote = RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .build(Instant::now())?;
    let mut local = RTCPeerConnectionBuilder::new()
        .with_media_engine(me2)
        .build(Instant::now())?;

    // The remote peer offers to send and receive.
    remote.add_track(new_video_track("remote-stream", "remote-track"))?;

    // The local peer attaches its own track, so its preference is sendrecv too.
    local.add_track(new_video_track("local-stream", "local-track"))?;

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Sendrecv,
        "a sendrecv offer from a sendrecv peer must be answered sendrecv:\n{}",
        answer.sdp
    );

    let transceiver_id = local.get_transceivers().next().expect("transceiver");
    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Sendrecv
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Sendrecv)
    );

    // Settled after the initial exchange: drain the events that requested it.
    let _ = count_negotiation_needed(&mut remote);
    let _ = count_negotiation_needed(&mut local);

    // The remote peer puts the call on hold: it re-offers sendonly. The answer
    // must not exceed the offer — recvonly — while the local preference stays
    // sendrecv so the call can be resumed without renegotiating the preference.
    let remote_transceiver_id = remote.get_transceivers().next().expect("transceiver");
    remote
        .rtp_transceiver(remote_transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendonly);
    assert_eq!(
        count_negotiation_needed(&mut remote),
        1,
        "changing the direction while stable requests renegotiation"
    );

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Recvonly,
        "a sendonly offer must be answered recvonly:\n{}",
        answer.sdp
    );

    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Sendrecv,
        "a remote offer must not rewrite the local preference"
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Recvonly)
    );

    // Both sides are settled: nothing may ask for renegotiation, otherwise an
    // application honouring the event would re-offer in an endless loop — the
    // re-offer would again be answered beyond the remote's envelope.
    assert_eq!(
        count_negotiation_needed(&mut remote),
        0,
        "remote must not loop renegotiation after a held call"
    );
    assert_eq!(
        count_negotiation_needed(&mut local),
        0,
        "local must not loop renegotiation after a held call"
    );

    // The remote peer escalates the hold to fully inactive. The answer must be
    // inactive without stopping the transceiver: inactive only pauses media
    // flow, so the transceiver must remain reusable.
    remote
        .rtp_transceiver(remote_transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Inactive);
    assert_eq!(count_negotiation_needed(&mut remote), 1);

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Inactive,
        "an inactive offer must be answered inactive:\n{}",
        answer.sdp
    );

    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert!(
        !transceiver.stopped(),
        "an inactive offer must not stop the transceiver"
    );
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Sendrecv,
        "an inactive offer must not rewrite the local preference"
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Inactive)
    );

    // The remote peer takes the call off hold again. Because the local
    // transceiver was never stopped and its preference was never rewritten,
    // the answer returns to sendrecv with no further negotiation needed.
    remote
        .rtp_transceiver(remote_transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendrecv);
    assert_eq!(count_negotiation_needed(&mut remote), 1);

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Sendrecv,
        "a sendrecv offer after inactive must be answered sendrecv:\n{}",
        answer.sdp
    );

    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert!(!transceiver.stopped());
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Sendrecv
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Sendrecv)
    );

    assert_eq!(
        count_negotiation_needed(&mut remote),
        0,
        "remote must not loop renegotiation after unhold"
    );
    assert_eq!(
        count_negotiation_needed(&mut local),
        0,
        "local must not loop renegotiation after unhold"
    );

    Ok(())
}

/// A remote offer must never rewrite the transceiver's local preference (the W3C
/// `[[Direction]]` slot): only the application sets it, and only answers record the
/// negotiated direction. Two consequences are asserted here:
///
/// - Answering a `recvonly` offer yields `sendonly` (preference ∩ reverse of the offer)
///   while the preference itself stays `sendrecv`.
/// - While the local application holds (preference `inactive`), a remote `sendrecv`
///   offer is answered `inactive` — the remote cannot talk the transceiver out of the
///   local hold — and taking the call off hold re-offers `sendrecv`.
#[test]
fn test_remote_offer_preserves_local_preference() -> Result<(), Box<dyn std::error::Error>> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let me2 = me.clone();

    let mut remote = RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .build(Instant::now())?;
    let mut local = RTCPeerConnectionBuilder::new()
        .with_media_engine(me2)
        .build(Instant::now())?;

    remote.add_track(new_video_track("remote-stream", "remote-track"))?;
    local.add_track(new_video_track("local-stream", "local-track"))?;

    negotiate(&mut remote, &mut local)?;
    let _ = count_negotiation_needed(&mut remote);
    let _ = count_negotiation_needed(&mut local);

    let transceiver_id = local.get_transceivers().next().expect("transceiver");

    // The remote peer stops sending and only wants to receive. The answer is
    // sendonly, computed from the local preference — not copied from a
    // preference mutated while applying the offer.
    let remote_transceiver_id = remote.get_transceivers().next().expect("transceiver");
    remote
        .rtp_transceiver(remote_transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Recvonly);
    assert_eq!(count_negotiation_needed(&mut remote), 1);

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Sendonly,
        "a recvonly offer must be answered sendonly when the local preference can send:\n{}",
        answer.sdp
    );
    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Sendrecv,
        "a recvonly offer must not rewrite the local preference"
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Sendonly)
    );

    // The local application puts the call on hold. A subsequent sendrecv offer
    // from the remote must be answered inactive, and un-holding locally must
    // produce a sendrecv offer again.
    local
        .rtp_transceiver(transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Inactive);
    assert_eq!(count_negotiation_needed(&mut local), 1);

    remote
        .rtp_transceiver(remote_transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendrecv);
    let _ = count_negotiation_needed(&mut remote);

    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Inactive,
        "a local hold must not be overridden by a remote sendrecv offer:\n{}",
        answer.sdp
    );
    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Inactive,
        "the local hold preference must be kept"
    );
    assert_eq!(
        transceiver.current_direction(),
        Some(RTCRtpTransceiverDirection::Inactive)
    );

    // Taking the call off hold re-advertises the restored preference.
    local
        .rtp_transceiver(transceiver_id)
        .expect("transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendrecv);
    assert_eq!(count_negotiation_needed(&mut local), 1);

    let offer = local.create_offer(None)?;
    assert_eq!(
        video_direction(&offer.sdp),
        RTCRtpTransceiverDirection::Sendrecv,
        "an offer must advertise the local preference:\n{}",
        offer.sdp
    );

    Ok(())
}

/// An SFU offers a `recvonly` section before it has anything to send on it. The answerer has no
/// track either, so the answer is `inactive`, and the transceiver made for the section is
/// `recvonly` (RFC 9429 section 5.10), so that it receives once the SFU does send.
#[test]
fn test_recvonly_offer_can_send_later() -> Result<(), Box<dyn std::error::Error>> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let me2 = me.clone();

    let mut remote = RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .build(Instant::now())?;
    let mut local = RTCPeerConnectionBuilder::new()
        .with_media_engine(me2)
        .build(Instant::now())?;

    remote.add_transceiver_from_kind(
        RtpCodecKind::Video,
        Some(RTCRtpTransceiverInit::default().with_direction(RTCRtpTransceiverDirection::Recvonly)),
    )?;
    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Inactive,
        "there is nothing to send to a recvonly offer:\n{}",
        answer.sdp
    );
    let transceiver_id = local.get_transceivers().next().expect("transceiver");
    let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
    assert_eq!(
        transceiver.direction(),
        RTCRtpTransceiverDirection::Recvonly
    );

    remote.add_track(new_video_track("remote-stream", "remote-track"))?;
    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Recvonly,
        "the track the remote peer added must be received:\n{}",
        answer.sdp
    );

    // A track added here goes out on the same section.
    local.add_track(new_video_track("local-stream", "local-track"))?;
    let answer = negotiate(&mut remote, &mut local)?;
    assert_eq!(
        video_direction(&answer.sdp),
        RTCRtpTransceiverDirection::Sendrecv,
        "{}",
        answer.sdp
    );
    assert_eq!(local.get_transceivers().count(), 1);

    Ok(())
}

/// A browser stops a transceiver by rejecting its m= section: port 0 in the next offer, often
/// with `a=inactive`, which RFC 3264 section 6 also lets it leave out. Unlike an `inactive`
/// offer on a live port (a hold), that stops the transceiver here too (W3C setRemoteDescription;
/// RFC 9429 section 4.2.2), so it is not offered again.
#[test]
fn test_rejected_offer_section_stops_the_transceiver() -> Result<(), Box<dyn std::error::Error>> {
    for (case, keep_direction) in [("with a=inactive", true), ("with no direction", false)] {
        let mut me = MediaEngine::default();
        me.register_default_codecs()?;
        let me2 = me.clone();

        let mut remote = RTCPeerConnectionBuilder::new()
            .with_media_engine(me)
            .build(Instant::now())?;
        let mut local = RTCPeerConnectionBuilder::new()
            .with_media_engine(me2)
            .build(Instant::now())?;
        remote.add_track(new_video_track("remote-stream", "remote-track"))?;
        local.add_track(new_video_track("local-stream", "local-track"))?;
        negotiate(&mut remote, &mut local)?;

        // The re-offer as a browser sends it once its transceiver is stopped.
        let offer = remote.create_offer(None)?;
        remote.set_local_description(Instant::now(), offer.clone())?;
        let mut sdp = String::new();
        let mut in_video = false;
        for line in offer.sdp.lines() {
            let line = if let Some(media) = line.strip_prefix("m=video ") {
                in_video = true;
                let (_port, rest) = media.split_once(' ').expect("m= line");
                format!("m=video 0 {rest}")
            } else {
                if line.starts_with("m=") {
                    in_video = false;
                }
                if in_video
                    && ["a=sendrecv", "a=sendonly", "a=recvonly", "a=inactive"].contains(&line)
                {
                    if !keep_direction {
                        continue;
                    }
                    "a=inactive".to_owned()
                } else {
                    line.to_owned()
                }
            };
            sdp.push_str(&line);
            sdp.push_str("\r\n");
        }
        local.set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp)?)?;

        let transceiver_id = local.get_transceivers().next().expect("transceiver");
        let transceiver = local.rtp_transceiver(transceiver_id).expect("transceiver");
        assert!(transceiver.stopped(), "{case}: a rejected section stops it");
        assert_eq!(
            transceiver.current_direction(),
            Some(RTCRtpTransceiverDirection::Stopped),
            "{case}"
        );

        let answer = local.create_answer(None)?;
        local.set_local_description(Instant::now(), answer)?;
        let reoffer = local.create_offer(None)?;
        assert!(
            reoffer
                .sdp
                .lines()
                .any(|line| line.starts_with("m=video 0 ")),
            "{case}: a stopped transceiver stays rejected in later offers"
        );
    }
    Ok(())
}
