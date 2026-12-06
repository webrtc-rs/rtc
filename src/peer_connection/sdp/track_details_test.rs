//! `track_details_from_sdp` and the optional appdata of "a=msid" (rtc#339).
//!
//! RFC 8830 Section 2 makes the appdata optional (`msid-value = msid-id [ SP msid-appdata ]`),
//! and RFC 9429 Section 5.2.1 has senders omit it. A section with only a stream id still gets a
//! track.

use super::*;
use std::io::Cursor;

fn tracks(media: &str) -> Vec<TrackDetails> {
    let sdp = format!(
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
         m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n\
         a=mid:1\r\na=sendonly\r\na=rtpmap:96 VP8/90000\r\n{media}"
    );
    let parsed = SessionDescription::unmarshal(&mut Cursor::new(sdp.as_bytes())).unwrap();
    track_details_from_sdp(&parsed)
}

fn ids(tracks: &[TrackDetails]) -> Vec<(&str, &str)> {
    tracks
        .iter()
        .map(|t| (t.stream_id.as_str(), t.track_id.as_str()))
        .collect()
}

#[test]
fn simulcast_section_without_appdata_gets_a_track() {
    let tracks = tracks(
        "a=msid:stream\r\n\
         a=rid:a send\r\na=rid:b send\r\na=rid:c send\r\na=simulcast:send a;b;c\r\n",
    );
    assert_eq!(vec![("stream", "1")], ids(&tracks));
    assert_eq!(vec!["a", "b", "c"], tracks[0].rids);
}

#[test]
fn section_without_appdata_or_ssrc_gets_an_implicit_track() {
    let tracks = tracks("a=msid:stream\r\n");
    assert_eq!(vec![("stream", "1")], ids(&tracks));
    assert_eq!(None, tracks[0].ssrc);
}

#[test]
fn ssrc_tracks_without_appdata_get_the_section_track_id() {
    for msid in [
        "a=msid:stream\r\na=ssrc:1000 cname:x\r\n",
        "a=ssrc:1000 msid:stream\r\n",
    ] {
        let tracks = tracks(msid);
        assert_eq!(vec![("stream", "1")], ids(&tracks), "{msid:?}");
        assert_eq!(Some(1000), tracks[0].ssrc, "{msid:?}");
    }
}

#[test]
fn the_default_track_id_is_the_same_in_every_offer() {
    let media = "a=msid:stream\r\na=rid:a send\r\na=simulcast:send a\r\n";
    assert_eq!(ids(&tracks(media)), ids(&tracks(media)));
}

#[test]
fn appdata_is_still_the_track_id() {
    for media in [
        "a=msid:stream track\r\na=rid:a send\r\na=simulcast:send a\r\n",
        "a=msid:stream track\r\n",
        "a=ssrc:1000 msid:stream track\r\n",
    ] {
        assert_eq!(vec![("stream", "track")], ids(&tracks(media)), "{media:?}");
    }
}

#[test]
fn malformed_msid_is_ignored() {
    for media in [
        "a=msid:stream track extra\r\n",
        "a=msid:\r\n",
        "a=msid: track\r\n",
    ] {
        assert!(tracks(media).is_empty(), "{media:?}");
    }
}

#[test]
fn ssrc_msid_without_appdata_keeps_the_track_id_of_its_stream() {
    let same = tracks("a=msid:stream track\r\na=ssrc:1000 msid:stream\r\n");
    assert_eq!(vec![("stream", "track")], ids(&same));
    assert!(!same[0].generated_track_id);

    // Another stream's track id is not taken over.
    let other = tracks("a=msid:stream track\r\na=ssrc:1000 msid:other\r\n");
    assert_eq!(vec![("other", "1")], ids(&other));
}

#[test]
fn only_a_made_up_track_id_is_marked_generated() {
    assert!(tracks("a=msid:stream\r\n")[0].generated_track_id);
    assert!(!tracks("a=msid:stream track\r\n")[0].generated_track_id);
}

/// Made-up ids are the MIDs, unique in a description (RFC 5888 Section 4): sections whose stream
/// ids and MIDs would join to the same string still get different track ids.
#[test]
fn made_up_track_ids_of_different_sections_differ() {
    let sdp = "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
               m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n\
               a=mid:1\r\na=sendonly\r\na=rtpmap:96 VP8/90000\r\na=msid:stream-a\r\n\
               m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\n\
               a=mid:a-1\r\na=sendonly\r\na=rtpmap:96 VP8/90000\r\na=msid:stream\r\n";
    let parsed = SessionDescription::unmarshal(&mut Cursor::new(sdp.as_bytes())).unwrap();
    let tracks = track_details_from_sdp(&parsed);
    assert_eq!(vec![("stream-a", "1"), ("stream", "a-1")], ids(&tracks));
}
