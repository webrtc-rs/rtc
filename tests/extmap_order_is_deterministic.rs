//! The `a=extmap` lines of a section used to come from a `HashMap`, so the same program gave a
//! different SDP on every run, and two sections of one offer listed them differently. They are in
//! the order of their ids. Extensions that were not negotiated yet get their ids in the order
//! they were registered.

use rtc::peer_connection::configuration::media_engine::MediaEngine;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{RTCRtpHeaderExtensionCapability, RtpCodecKind};
use std::time::Instant;

/// Enough that a random order has a chance of 1 in 10! to be the expected one.
const EXTENSIONS: u16 = 10;

fn uri(extension: u16) -> String {
    format!("urn:example:{extension}")
}

/// A peer that registers the extensions in the given order.
fn peer(extensions: impl Iterator<Item = u16>) -> RTCPeerConnection {
    let mut media = MediaEngine::default();
    media.register_default_codecs().unwrap();
    for extension in extensions {
        let capability = RTCRtpHeaderExtensionCapability {
            uri: uri(extension),
        };
        media
            .register_header_extension(capability, RtpCodecKind::Video, None)
            .unwrap();
    }
    RTCPeerConnectionBuilder::new()
        .with_media_engine(media)
        .build(Instant::now())
        .unwrap()
}

/// The `a=extmap` lines of each media section, as id and URI.
fn extmaps(description: &RTCSessionDescription) -> Vec<Vec<(u16, String)>> {
    let sections = description.sdp.split("\r\nm=").skip(1);
    sections
        .map(|section| {
            section
                .lines()
                .filter_map(|line| line.strip_prefix("a=extmap:")?.split_once(' '))
                .map(|(id, uri)| (id.parse().unwrap(), uri.to_owned()))
                .collect()
        })
        .collect()
}

#[test]
fn extmap_lines_are_in_the_order_of_their_ids() {
    let expected: Vec<_> = (1..=EXTENSIONS).map(|id| (id, uri(id))).collect();

    let mut offerer = peer(1..=EXTENSIONS);
    for _ in 0..2 {
        offerer
            .add_transceiver_from_kind(RtpCodecKind::Video, None)
            .unwrap();
    }
    let offer = offerer.create_offer(None).unwrap();
    assert_eq!(extmaps(&offer), [expected.clone(), expected.clone()]);
    offerer
        .set_local_description(Instant::now(), offer.clone())
        .unwrap();

    // The answerer takes the ids of the offer, whatever order it registered the extensions in.
    let mut answerer = peer((1..=EXTENSIONS).rev());
    answerer
        .set_remote_description(Instant::now(), offer)
        .unwrap();
    let answer = answerer.create_answer(None).unwrap();
    assert_eq!(extmaps(&answer), [expected.clone(), expected.clone()]);
    answerer
        .set_local_description(Instant::now(), answer.clone())
        .unwrap();
    offerer
        .set_remote_description(Instant::now(), answer)
        .unwrap();

    // Negotiated by now, on both sides.
    for pc in [&mut offerer, &mut answerer] {
        let offer = pc.create_offer(None).unwrap();
        assert_eq!(extmaps(&offer), [expected.clone(), expected.clone()]);
    }
}
