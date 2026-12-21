//! A remote `a=msid` without appdata (rtc#339).
//!
//! RFC 8830 section 2 makes the track id (`msid-appdata`) optional and RFC 9429 section 5.2.1 has
//! a sender omit it. The receiver then creates the track and assigns its id (RFC 8830 section 3),
//! and keeps the track already associated with the media section (section 3.2.2).
//!
//! An rtc offerer sends two video tracks. Its offer is rewritten the way such a sender would write
//! it, and the answerer's receiver tracks are checked after each negotiation.

use anyhow::{Context, Result, ensure};
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
    RtpCodecKind,
};
use std::time::Instant;

fn vp8() -> RTCRtpCodec {
    RTCRtpCodec {
        mime_type: MIME_TYPE_VP8.to_owned(),
        clock_rate: 90000,
        ..Default::default()
    }
}

fn peer() -> Result<RTCPeerConnection> {
    let mut media_engine = MediaEngine::default();
    media_engine.register_codec(
        RTCRtpCodecParameters {
            rtp_codec: vp8(),
            payload_type: 96,
        },
        RtpCodecKind::Video,
    )?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(Instant::now())?)
}

/// An offerer sending tracks `cam-a` and `cam-b` of stream `stream`.
fn offerer() -> Result<RTCPeerConnection> {
    let mut pc = peer()?;
    for (track_id, ssrc) in [("cam-a", 1001), ("cam-b", 1002)] {
        pc.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            track_id.to_owned(),
            track_id.to_owned(),
            RtpCodecKind::Video,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(ssrc),
                    ..Default::default()
                },
                codec: vp8(),
                ..Default::default()
            }],
        ))?;
    }
    Ok(pc)
}

/// `a=msid:<stream>` and `a=ssrc:<n> msid:<stream>`, as RFC 9429 section 5.2.1 writes them.
fn without_appdata(sdp: &str) -> String {
    rewrite(sdp, |line| {
        if line.starts_with("a=msid:") || (line.starts_with("a=ssrc:") && line.contains(" msid:")) {
            let keep = if line.starts_with("a=msid:") { 1 } else { 2 };
            Some(line.split(' ').take(keep).collect::<Vec<_>>().join(" "))
        } else {
            Some(line.to_owned())
        }
    })
}

/// No `a=ssrc` or `a=ssrc-group` lines: streams are identified by MID (RFC 9143 section 9.2).
fn without_ssrcs(sdp: &str) -> String {
    rewrite(sdp, |line| {
        (!line.starts_with("a=ssrc:") && !line.starts_with("a=ssrc-group:"))
            .then(|| line.to_owned())
    })
}

/// Each section's `a=msid` line moved after its `a=ssrc` lines, and the source-level
/// `a=ssrc:<n> msid:` lines dropped, so the media-level line alone names the track.
fn msid_last(sdp: &str) -> String {
    let mut out = String::new();
    let mut msid: Option<&str> = None;
    for line in sdp.split_terminator("\r\n") {
        if line.starts_with("a=ssrc:") && line.contains(" msid:") {
            continue;
        }
        if line.starts_with("m=")
            && let Some(msid) = msid.take()
        {
            out.push_str(msid);
            out.push_str("\r\n");
        }
        if line.starts_with("a=msid:") {
            msid = Some(line);
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if let Some(msid) = msid {
        out.push_str(msid);
        out.push_str("\r\n");
    }
    out
}

fn rewrite(sdp: &str, line: impl Fn(&str) -> Option<String>) -> String {
    sdp.split_terminator("\r\n")
        .filter_map(line)
        .map(|line| line + "\r\n")
        .collect()
}

/// One offer/answer exchange, the offer rewritten by `munge` before the answerer applies it.
fn negotiate(
    offerer: &mut RTCPeerConnection,
    answerer: &mut RTCPeerConnection,
    munge: impl Fn(&str) -> String,
) -> Result<()> {
    let now = Instant::now();
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(now, offer.clone())?;
    answerer.set_remote_description(now, RTCSessionDescription::offer(munge(&offer.sdp))?)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    offerer.set_remote_description(now, answer)?;
    Ok(())
}

/// The answerer's receiver tracks as (mid, stream id, track id), in MID order.
fn remote_tracks(pc: &mut RTCPeerConnection) -> Result<Vec<(String, String, String)>> {
    let mut tracks = vec![];
    for id in pc.get_transceivers().collect::<Vec<_>>() {
        let transceiver = pc.rtp_transceiver(id).context("transceiver")?;
        let mid = transceiver.mid().clone().unwrap_or_default();
        let Some(receiver) = transceiver.receiver() else {
            continue;
        };
        let receiver = pc.rtp_receiver(receiver).context("receiver")?;
        let track = receiver.track();
        tracks.push((mid, track.stream_id().clone(), track.track_id().clone()));
    }
    tracks.sort();
    Ok(tracks)
}

fn assigned(tracks: &[(String, String, String)]) -> Result<()> {
    ensure!(tracks.len() == 2, "{tracks:?}");
    ensure!(
        tracks.iter().all(|(_, stream, track)| stream == "stream"
            && !track.is_empty()
            && track != "cam-a"
            && track != "cam-b"),
        "receiver-assigned ids expected: {tracks:?}"
    );
    ensure!(tracks[0].2 != tracks[1].2, "track ids collide: {tracks:?}");
    Ok(())
}

/// Several media sections declaring neither SSRC nor track id negotiate, and each gets its own
/// track. Before, the answerer refused the offer once a section was given a track.
#[test]
fn sections_without_ssrc_or_appdata_each_get_a_track() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);

    negotiate(&mut offerer, &mut answerer, |sdp| {
        without_ssrcs(&without_appdata(sdp))
    })?;

    assigned(&remote_tracks(&mut answerer)?)
}

/// Several media sections without `a=ssrc` lines negotiate; their streams are identified by
/// MID. Before, the answerer refused such an offer.
#[test]
fn sections_without_ssrc_negotiate() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);

    negotiate(&mut offerer, &mut answerer, without_ssrcs)?;

    let tracks = remote_tracks(&mut answerer)?;
    ensure!(
        tracks
            .iter()
            .map(|(_, stream, track)| (stream.as_str(), track.as_str()))
            .eq([("stream", "cam-a"), ("stream", "cam-b")]),
        "{tracks:?}"
    );
    Ok(())
}

/// A section with `a=ssrc` lines but no appdata gets a track too.
#[test]
fn ssrc_sections_without_appdata_each_get_a_track() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);

    negotiate(&mut offerer, &mut answerer, without_appdata)?;

    assigned(&remote_tracks(&mut answerer)?)
}

/// Applying the same offer again keeps the tracks: the id is the media section's, not chosen
/// afresh from each description.
#[test]
fn reapplying_the_offer_keeps_the_assigned_track_ids() -> Result<()> {
    for munge in [
        |sdp: &str| without_ssrcs(&without_appdata(sdp)),
        |sdp: &str| without_appdata(sdp),
    ] {
        let (mut offerer, mut answerer) = (offerer()?, peer()?);
        negotiate(&mut offerer, &mut answerer, munge)?;
        let first = remote_tracks(&mut answerer)?;
        assigned(&first)?;

        negotiate(&mut offerer, &mut answerer, munge)?;
        let second = remote_tracks(&mut answerer)?;
        ensure!(first == second, "{first:?} became {second:?}");
    }
    Ok(())
}

/// A later description that drops the appdata keeps the tracks the earlier one named
/// (RFC 8830 section 3.2.2: a track is created only if none is associated with the section).
#[test]
fn dropping_the_appdata_keeps_the_track_ids() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);
    negotiate(&mut offerer, &mut answerer, str::to_owned)?;
    let named = remote_tracks(&mut answerer)?;
    ensure!(
        named
            .iter()
            .map(|(_, stream, track)| (stream.as_str(), track.as_str()))
            .eq([("stream", "cam-a"), ("stream", "cam-b")]),
        "{named:?}"
    );

    negotiate(&mut offerer, &mut answerer, without_appdata)?;
    let dropped = remote_tracks(&mut answerer)?;
    ensure!(named == dropped, "{named:?} became {dropped:?}");
    Ok(())
}

/// The track an `a=msid` names does not depend on whether the line comes before or after the
/// section's `a=ssrc` lines.
#[test]
fn an_msid_after_the_ssrc_lines_names_their_track() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);

    negotiate(&mut offerer, &mut answerer, msid_last)?;

    let tracks = remote_tracks(&mut answerer)?;
    ensure!(
        tracks
            .iter()
            .map(|(_, stream, track)| (stream.as_str(), track.as_str()))
            .eq([("stream", "cam-a"), ("stream", "cam-b")]),
        "{tracks:?}"
    );
    Ok(())
}

/// The second section's offer names its track `cam-a`, the id the first section's track had
/// before its appdata was dropped. The named track has that id and the first gets a new one.
#[test]
fn an_id_another_section_names_is_not_kept() -> Result<()> {
    let (mut offerer, mut answerer) = (offerer()?, peer()?);
    negotiate(&mut offerer, &mut answerer, str::to_owned)?;

    negotiate(&mut offerer, &mut answerer, |sdp| {
        without_appdata(sdp)
            .split_inclusive("\r\n")
            .scan(0, |sections, line| {
                *sections += usize::from(line.starts_with("m="));
                Some(if *sections == 2 && line.starts_with("a=msid:") {
                    "a=msid:other cam-a\r\n"
                } else if *sections == 2 && line.contains(" msid:") {
                    ""
                } else {
                    line
                })
            })
            .collect()
    })?;

    let tracks = remote_tracks(&mut answerer)?;
    ensure!(
        tracks[1] == ("1".into(), "other".into(), "cam-a".into()),
        "{tracks:?}"
    );
    ensure!(
        !tracks[0].2.is_empty() && tracks[0].2 != "cam-a" && tracks[0].1 == "stream",
        "{tracks:?}"
    );
    Ok(())
}
