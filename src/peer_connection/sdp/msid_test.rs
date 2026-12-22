//! `a=msid` handling in `track_details_from_sdp` (rtc#339).
//!
//! RFC 8830 section 2: `msid-value = msid-id [ SP msid-appdata ]`, so the track id (the appdata)
//! is optional, and RFC 9429 section 5.2.1 has a sender omit it. A section's tracks also must not
//! depend on the order of its attributes.

use super::*;
use std::io::Cursor;

fn parse(sections: &[String]) -> Vec<TrackDetails> {
    let mut sdp =
        String::from("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n");
    for section in sections {
        sdp.push_str(section);
    }
    let parsed = SessionDescription::unmarshal(&mut Cursor::new(sdp.as_bytes())).expect("SDP");
    track_details_from_sdp(&parsed)
}

/// A sendonly VP8 section with the given MID and extra attribute lines.
fn section(mid: &str, lines: &[&str]) -> String {
    let mut s = format!(
        "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\na=sendonly\r\n\
         a=rtpmap:96 VP8/90000\r\na=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n"
    );
    for line in lines {
        s.push_str(line);
        s.push_str("\r\n");
    }
    s
}

/// (mid, stream id, track id, ssrc, rtx ssrc, rids) of each track.
type Summary = (
    String,
    String,
    String,
    Option<u32>,
    Option<u32>,
    Vec<String>,
);

fn summary(tracks: &[TrackDetails]) -> Vec<Summary> {
    tracks
        .iter()
        .map(|t| {
            (
                t.mid.clone(),
                t.stream_id.clone(),
                t.track_id.clone(),
                t.ssrc,
                t.rtx_ssrc,
                t.rids.clone(),
            )
        })
        .collect()
}

fn track(mid: &str, stream: &str, track: &str, ssrc: Option<u32>, rtx: Option<u32>) -> Summary {
    (mid.into(), stream.into(), track.into(), ssrc, rtx, vec![])
}

const RIDS: [&str; 3] = ["a=rid:f send", "a=rid:h send", "a=simulcast:send f;h"];

#[test]
fn simulcast_section_without_appdata_has_a_track() {
    let tracks = parse(&[section("0", &[&["a=msid:stream"][..], &RIDS[..]].concat())]);

    let mut expected = track("0", "stream", "", None, None);
    expected.5 = vec!["f".into(), "h".into()];
    assert_eq!(summary(&tracks), [expected]);
}

#[test]
fn section_without_ssrc_or_appdata_has_an_implicit_track() {
    let tracks = parse(&[section("0", &["a=msid:stream"])]);

    assert_eq!(summary(&tracks), [track("0", "stream", "", None, None)]);
}

#[test]
fn every_section_without_ssrc_or_appdata_has_its_own_track() {
    let tracks = parse(&[
        section("0", &["a=msid:stream"]),
        section("1", &["a=msid:stream"]),
    ]);

    assert_eq!(
        summary(&tracks),
        [
            track("0", "stream", "", None, None),
            track("1", "stream", "", None, None)
        ]
    );
}

#[test]
fn ssrc_track_takes_the_stream_of_an_msid_without_appdata() {
    let tracks = parse(&[section(
        "0",
        &[
            "a=msid:stream",
            "a=ssrc-group:FID 1 2",
            "a=ssrc:1 cname:c",
            "a=ssrc:2 cname:c",
        ],
    )]);

    assert_eq!(
        summary(&tracks),
        [track("0", "stream", "", Some(1), Some(2))]
    );
}

#[test]
fn source_level_msid_without_appdata_names_the_stream() {
    let tracks = parse(&[section("0", &["a=ssrc:1 cname:c", "a=ssrc:1 msid:stream"])]);

    assert_eq!(summary(&tracks), [track("0", "stream", "", Some(1), None)]);
}

#[test]
fn appdata_is_still_the_track_id() {
    let tracks = parse(&[
        section("0", &["a=msid:stream track", "a=ssrc:1 cname:c"]),
        section("1", &[&["a=msid:stream layers"][..], &RIDS[..]].concat()),
    ]);

    let mut layers = track("1", "stream", "layers", None, None);
    layers.5 = vec!["f".into(), "h".into()];
    assert_eq!(
        summary(&tracks),
        [track("0", "stream", "track", Some(1), None), layers]
    );
}

/// The media-level and source-level lines name the same track, so the appdata of either stands
/// when the other has none, but not when it is about another stream.
#[test]
fn appdata_on_either_line_names_the_track() {
    let media_level = parse(&[section(
        "0",
        &["a=msid:stream track", "a=ssrc:1 msid:stream"],
    )]);
    assert_eq!(
        summary(&media_level),
        [track("0", "stream", "track", Some(1), None)]
    );

    let source_level = parse(&[section(
        "0",
        &[
            &["a=ssrc:1 msid:stream track", "a=msid:stream"][..],
            &RIDS[..],
        ]
        .concat(),
    )]);
    let mut layers = track("0", "stream", "track", None, None);
    layers.5 = vec!["f".into(), "h".into()];
    assert_eq!(summary(&source_level), [layers]);

    let other_stream = parse(&[section(
        "0",
        &["a=msid:stream track", "a=ssrc:1 msid:other"],
    )]);
    assert_eq!(
        summary(&other_stream),
        [track("0", "other", "", Some(1), None)]
    );
}

#[test]
fn malformed_msid_is_ignored() {
    for value in ["a=msid:", "a=msid:stream track extra", "a=msid: track"] {
        let tracks = parse(&[section("0", &[value])]);
        // As without one: there is a track, whose ids the receiver assigns.
        assert_eq!(
            summary(&tracks),
            [track("0", "", "", None, None)],
            "{value}"
        );
    }
}

/// The same section, attributes in any order, has the same tracks: `a=msid` and `a=ssrc-group`
/// lines apply to `a=ssrc` lines before them as well as after.
#[test]
fn tracks_do_not_depend_on_attribute_order() {
    let lines = [
        "a=msid:stream track",
        "a=ssrc-group:FID 1 2",
        "a=ssrc:1 cname:c",
        "a=ssrc:2 cname:c",
    ];
    let expected = [track("0", "stream", "track", Some(1), Some(2))];

    let orders: [[usize; 4]; 4] = [[0, 1, 2, 3], [2, 3, 0, 1], [2, 3, 1, 0], [3, 2, 1, 0]];
    for order in orders {
        let reordered: Vec<&str> = order.iter().map(|&i| lines[i]).collect();
        let tracks = parse(&[section("0", &reordered)]);
        assert_eq!(summary(&tracks), expected, "{reordered:?}");
    }
}
