//! `a=msid` parsing in `track_details_from_sdp` (RFC 8830 §2: `msid-id [SP msid-appdata]`).

use super::*;
use std::io::Cursor;

fn parse(media_sections: &[&str]) -> Vec<TrackDetails> {
    let mut sdp = String::from("v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n");
    for m in media_sections {
        sdp.push_str(m);
    }
    let s = SessionDescription::unmarshal(&mut Cursor::new(sdp.as_bytes())).unwrap();
    track_details_from_sdp(&s)
}

fn video_section(mid: &str, lines: &[&str]) -> String {
    let mut m = format!(
        "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\na=sendonly\r\n"
    );
    for l in lines {
        m.push_str(l);
        m.push_str("\r\n");
    }
    m
}

#[test]
fn msid_with_appdata_is_unchanged() {
    let tracks = parse(&[&video_section(
        "0",
        &["a=msid:stream track", "a=ssrc:1000 cname:x"],
    )]);
    assert_eq!(tracks.len(), 1);
    assert_eq!(tracks[0].stream_id, "stream");
    assert_eq!(tracks[0].track_id, "track");
    assert_eq!(tracks[0].ssrc, Some(1000));
}

#[test]
fn simulcast_msid_without_appdata_creates_a_track() {
    let tracks = parse(&[&video_section(
        "0",
        &[
            "a=msid:stream",
            "a=rid:a send",
            "a=rid:b send",
            "a=simulcast:send a;b",
        ],
    )]);
    assert_eq!(tracks.len(), 1, "one simulcast track expected: {tracks:?}");
    assert_eq!(tracks[0].stream_id, "stream");
    assert!(!tracks[0].track_id.is_empty());
    assert_eq!(tracks[0].rids, vec!["a".to_string(), "b".to_string()]);
}

#[test]
fn implicit_msid_without_appdata_creates_a_track() {
    let tracks = parse(&[&video_section("0", &["a=msid:stream"])]);
    assert_eq!(tracks.len(), 1, "one implicit track expected: {tracks:?}");
    assert_eq!(tracks[0].stream_id, "stream");
    assert!(!tracks[0].track_id.is_empty());
    assert_eq!(tracks[0].ssrc, None);
}

#[test]
fn ssrc_track_inherits_stream_id_and_gets_a_track_id() {
    let tracks = parse(&[&video_section(
        "0",
        &["a=msid:stream", "a=ssrc:1000 cname:x"],
    )]);
    assert_eq!(tracks.len(), 1);
    assert_eq!(tracks[0].stream_id, "stream");
    assert!(!tracks[0].track_id.is_empty());
    assert_eq!(tracks[0].ssrc, Some(1000));
}

#[test]
fn generated_track_id_is_stable_and_unique_per_section() {
    let section = |mid: &str| video_section(mid, &["a=msid:stream"]);
    let first = parse(&[&section("0"), &section("1")]);
    let again = parse(&[&section("0"), &section("1")]);
    assert_eq!(first.len(), 2);
    assert_ne!(first[0].track_id, first[1].track_id);
    // Renegotiating the same description must keep the identity, otherwise the
    // receiver's track would be torn down and recreated each time.
    assert_eq!(first[0].track_id, again[0].track_id);
    assert_eq!(first[1].track_id, again[1].track_id);
}

#[test]
fn generated_track_id_does_not_collide_with_explicit_ids() {
    let probe = parse(&[&video_section("1", &["a=msid:stream"])]);
    let generated = probe[0].track_id.clone();
    // Another section explicitly (and adversarially) uses the id we would generate.
    let tracks = parse(&[
        &video_section("0", &[&format!("a=msid:stream {generated}")]),
        &video_section("1", &["a=msid:stream"]),
    ]);
    assert_eq!(tracks.len(), 2);
    assert_eq!(tracks[0].track_id, generated);
    assert_ne!(tracks[1].track_id, tracks[0].track_id);
}

#[test]
fn malformed_msid_is_still_ignored() {
    // Empty value and >2 tokens carry no usable identity.
    for bad in ["a=msid:", "a=msid:s t extra"] {
        let tracks = parse(&[&video_section("0", &[bad])]);
        assert!(tracks.is_empty(), "{bad}: {tracks:?}");
    }
}
