//! The members and attributes that W3C webrtc-pc has as optional or nullable, and `stopped`.

use anyhow::{Context, Result};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{
    MIME_TYPE_OPUS, MIME_TYPE_VP8, MediaEngine,
};
use rtc::peer_connection::sdp::{RTCSdpType, RTCSessionDescription};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability,
    RtpCodecKind,
};
use rtc::rtp_transceiver::{
    RTCRtpTransceiverDirection, RTCRtpTransceiverId, RTCRtpTransceiverInit,
};
use rtc::shared::error::Error;
use std::time::Instant;

fn peer() -> Result<RTCPeerConnection> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs()?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(Instant::now())?)
}

fn coding(ssrc: u32) -> RTCRtpCodingParameters {
    RTCRtpCodingParameters::default().with_ssrc(ssrc)
}

fn codec(kind: RtpCodecKind) -> RTCRtpCodec {
    match kind {
        RtpCodecKind::Audio => RTCRtpCodec::default()
            .with_mime_type(MIME_TYPE_OPUS.to_owned())
            .with_clock_rate(48000)
            .with_channels(2),
        _ => RTCRtpCodec::default()
            .with_mime_type(MIME_TYPE_VP8.to_owned())
            .with_clock_rate(90000),
    }
}

fn track(kind: RtpCodecKind, encodings: Vec<RTCRtpEncodingParameters>) -> MediaStreamTrack {
    let id = |name: &str| name.to_owned();
    MediaStreamTrack::new(id("stream"), id("track"), id("label"), kind, encodings)
}

/// The preferred and the negotiated direction.
fn directions(
    pc: &mut RTCPeerConnection,
    id: RTCRtpTransceiverId,
) -> Result<(
    RTCRtpTransceiverDirection,
    Option<RTCRtpTransceiverDirection>,
)> {
    let transceiver = pc.rtp_transceiver(id).context("transceiver")?;
    Ok((transceiver.direction(), transceiver.current_direction()))
}

/// A transceiver that only sends.
fn add_video(pc: &mut RTCPeerConnection) -> Result<RTCRtpTransceiverId> {
    let video = track(
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters::default()],
    );
    let init =
        RTCRtpTransceiverInit::default().with_direction(RTCRtpTransceiverDirection::Sendonly);
    Ok(pc.add_transceiver_from_track(video, Some(init))?)
}

fn offer(from: &mut RTCPeerConnection, to: &mut RTCPeerConnection) -> Result<String> {
    let offer = from.create_offer(None)?;
    from.set_local_description(Instant::now(), offer.clone())?;
    to.set_remote_description(Instant::now(), offer.clone())?;
    Ok(offer.sdp)
}

fn answer(from: &mut RTCPeerConnection, to: &mut RTCPeerConnection) -> Result<String> {
    let answer = from.create_answer(None)?;
    from.set_local_description(Instant::now(), answer.clone())?;
    to.set_remote_description(Instant::now(), answer.clone())?;
    Ok(answer.sdp)
}

/// `stopped` from `stop()` on for the preferred direction, and for the negotiated one once the
/// section was rejected. No description says so: it is no SDP direction (RFC 8866 section 6.7).
#[test]
fn directions_of_a_transceiver_from_the_first_offer_to_its_end() -> Result<()> {
    use RTCRtpTransceiverDirection::*;
    let (mut a, mut b) = (peer()?, peer()?);
    let id = add_video(&mut a)?;
    assert_eq!(directions(&mut a, id)?, (Sendonly, None));
    assert_eq!(a.rtp_transceiver(id).context("transceiver")?.mid(), None);

    offer(&mut a, &mut b)?;
    assert_eq!(directions(&mut a, id)?, (Sendonly, None));
    assert_eq!(
        a.rtp_transceiver(id).context("transceiver")?.mid(),
        Some("0")
    );
    answer(&mut b, &mut a)?;
    let remote_id = b.get_transceivers().next().context("transceiver")?;
    assert_eq!(directions(&mut a, id)?, (Sendonly, Some(Sendonly)));
    assert_eq!(directions(&mut b, remote_id)?, (Recvonly, Some(Recvonly)));

    a.rtp_transceiver(id).context("transceiver")?.stop()?;
    assert_eq!(directions(&mut a, id)?, (Stopped, Some(Inactive)));
    a.rtp_transceiver(id)
        .context("transceiver")?
        .set_direction(Sendrecv);
    assert_eq!(directions(&mut a, id)?, (Stopped, Some(Inactive)));

    let rejected = offer(&mut a, &mut b)?;
    assert_eq!(directions(&mut b, remote_id)?, (Stopped, Some(Stopped)));
    let answered = answer(&mut b, &mut a)?;
    for sdp in [rejected, answered] {
        assert!(sdp.contains("m=video 0 "), "{sdp}");
        assert!(!sdp.contains("stopped"), "{sdp}");
    }
    assert!(a.rtp_transceiver(id).is_none() && b.rtp_transceiver(remote_id).is_none());
    Ok(())
}

/// A stop does not change an answer to an offer that came in meanwhile, which has a direction.
#[test]
fn an_answer_after_a_stop_has_an_sdp_direction() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    add_video(&mut a)?;
    offer(&mut a, &mut b)?;
    answer(&mut b, &mut a)?;
    offer(&mut a, &mut b)?;
    let id = b.get_transceivers().next().context("transceiver")?;
    b.rtp_transceiver(id).context("transceiver")?.stop()?;
    let sdp = answer(&mut b, &mut a)?;
    assert!(
        !sdp.contains("stopped") && sdp.contains("a=recvonly"),
        "{sdp}"
    );
    Ok(())
}

#[test]
fn a_rollback_takes_the_negotiated_direction_back() -> Result<()> {
    let (mut a, mut b) = (peer()?, peer()?);
    let id = add_video(&mut a)?;
    offer(&mut a, &mut b)?;
    let mut rollback = RTCSessionDescription::default();
    rollback.sdp_type = RTCSdpType::Rollback;
    a.set_local_description(Instant::now(), rollback)?;
    let transceiver = a.rtp_transceiver(id).context("transceiver")?;
    assert_eq!(transceiver.current_direction(), None);
    assert_eq!(transceiver.mid(), None);
    Ok(())
}

/// Only `stop()` stops a transceiver.
#[test]
fn stopped_is_no_input() -> Result<()> {
    use RTCRtpTransceiverDirection::*;
    let mut pc = peer()?;
    let init = || Some(RTCRtpTransceiverInit::default().with_direction(Stopped));
    let video = track(
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters::default()],
    );
    assert!(pc.add_transceiver_from_track(video, init()).is_err());
    assert!(
        pc.add_transceiver_from_kind(RtpCodecKind::Video, init())
            .is_err()
    );
    assert_eq!(pc.get_transceivers().count(), 0);

    let id = pc.add_transceiver_from_kind(RtpCodecKind::Video, None)?;
    let mut transceiver = pc.rtp_transceiver(id).context("transceiver")?;
    transceiver.set_direction(Stopped);
    assert!(!transceiver.stopped());
    assert_eq!(transceiver.direction(), Recvonly);

    let extension = RTCRtpHeaderExtensionCapability::default()
        .with_uri("urn:ietf:params:rtp-hdrext:toffset".to_owned());
    assert_eq!(
        MediaEngine::default().register_header_extension(
            extension,
            RtpCodecKind::Video,
            Some(Stopped)
        ),
        Err(Error::ErrRegisterHeaderExtensionInvalidDirection)
    );
    Ok(())
}

/// What a track's encoding says reaches the sender, except that audio has nothing to scale.
#[test]
fn a_sender_takes_over_the_encoding_of_its_track() -> Result<()> {
    assert!(RTCRtpEncodingParameters::default().active);

    for kind in [RtpCodecKind::Video, RtpCodecKind::Audio] {
        let encoding = RTCRtpEncodingParameters::default()
            .with_rtp_coding_parameters(coding(1000))
            .with_codec(codec(kind))
            .with_active(false)
            .with_max_bitrate(500_000)
            .with_max_framerate(15.0)
            .with_scale_resolution_down_by(2.0);
        let mut pc = peer()?;
        let id = pc.add_track(track(kind, vec![encoding]))?;
        let mut sender = pc.rtp_sender(id).context("sender")?;
        let encoding = sender.get_parameters().encodings[0].clone();
        assert!(!encoding.active);
        assert_eq!(encoding.max_bitrate, Some(500_000));
        assert_eq!(encoding.rtp_coding_parameters.rid, None);
        let mime_type = encoding.codec.as_ref().map(|c| c.mime_type.clone());
        assert_eq!(mime_type, Some(codec(kind).mime_type));
        let is_video = kind == RtpCodecKind::Video;
        assert_eq!(encoding.max_framerate, is_video.then_some(15.0));
        assert_eq!(encoding.scale_resolution_down_by, is_video.then_some(2.0));
    }
    Ok(())
}

/// Not set is `None`. An empty RID or codec is an error, and no longer the same.
#[test]
fn an_empty_rid_or_codec_is_an_error() -> Result<()> {
    let valid = RTCRtpEncodingParameters::default().with_rtp_coding_parameters(coding(1000));
    let empty_rid = valid
        .clone()
        .with_rtp_coding_parameters(coding(1000).with_rid(String::new()));
    let empty_codec = valid.clone().with_codec(RTCRtpCodec::default());
    for (encoding, expected) in [
        (valid, None),
        (empty_rid, Some(Error::ErrRTPSenderRidNil)),
        (empty_codec, Some(Error::ErrRTPTransceiverCodecUnsupported)),
    ] {
        let init = || {
            RTCRtpTransceiverInit::default()
                .with_direction(RTCRtpTransceiverDirection::Sendonly)
                .with_send_encodings(vec![encoding.clone()])
        };
        let video = track(RtpCodecKind::Video, vec![encoding.clone()]);
        assert_eq!(peer()?.add_track(video.clone()).err(), expected);
        assert_eq!(
            peer()?
                .add_transceiver_from_track(video, Some(init()))
                .err(),
            expected
        );
        assert_eq!(
            peer()?
                .add_transceiver_from_kind(RtpCodecKind::Video, Some(init()))
                .err(),
            expected
        );
    }
    Ok(())
}
