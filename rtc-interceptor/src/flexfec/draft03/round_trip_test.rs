//! FlexFEC draft-03 encoder and decoder, validating each other.
//!
//! Upstream has no test that runs its encoder against its decoder — the decoder is never
//! constructed outside its own unit tests, and the encoder's tests stop at "a packet came out".
//! So this is the evidence that the two halves agree, and the only place the format is exercised
//! end to end: encode a block, drop one packet, decode, and require the packet that comes back to
//! be byte-identical to the one that was lost.
//!
//! Byte-identical matters. A recovery that gets the payload right but the marker bit, timestamp or
//! payload type wrong produces a packet a decoder will accept and render incorrectly, which is
//! worse than losing it.

use super::decoder::FlexFec03Decoder;
use super::encoder::FlexFec03Encoder;
use shared::marshal::{Marshal, MarshalSize, Unmarshal};

const MEDIA_SSRC: u32 = 476_325_762;
const REPAIR_SSRC: u32 = 867_589_674;
const REPAIR_PT: u8 = 49;

fn media_packet(sequence_number: u16, payload: &[u8]) -> rtp::Packet {
    rtp::Packet::new(
        rtp::header::Header::default()
            .with_version(2)
            .with_marker(true)
            .with_payload_type(96)
            .with_sequence_number(sequence_number)
            .with_timestamp(3_653_407_706u32.wrapping_add(u32::from(sequence_number) * 3000))
            .with_ssrc(MEDIA_SSRC),
        payload.to_vec().into(),
    )
}

fn block(first: u16, count: u16) -> Vec<rtp::Packet> {
    (0..count)
        .map(|offset| {
            media_packet(
                first.wrapping_add(offset),
                &[1, 2, 3, 4, 5, offset as u8, 0xAB],
            )
        })
        .collect()
}

fn encode(media: &[rtp::Packet], num_fec_packets: u32) -> Vec<rtp::Packet> {
    FlexFec03Encoder::new(REPAIR_PT, REPAIR_SSRC).encode(media, num_fec_packets)
}

fn bytes_of(packet: &rtp::Packet) -> Vec<u8> {
    let mut buffer = vec![0u8; packet.marshal_size()];
    packet.marshal_to(&mut buffer).expect("marshal");
    buffer
}

/// Every media packet in the block, dropped in turn, must be recoverable — mirroring upstream's
/// `checkAnyPacketCanBeRecovered`. One packet recovering is luck; all of them recovering is the
/// coverage being right.
fn assert_every_packet_is_recoverable(media: &[rtp::Packet], repair: &[rtp::Packet]) {
    for lost in 0..media.len() {
        let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);

        let mut recovered = Vec::new();
        for (index, packet) in media.iter().enumerate() {
            if index != lost {
                recovered.extend(decoder.decode(packet.clone()));
            }
        }
        assert!(
            recovered.is_empty(),
            "nothing is recovered before a repair packet arrives (lost {lost})"
        );

        for packet in repair {
            recovered.extend(decoder.decode(packet.clone()));
        }

        assert_eq!(
            1,
            recovered.len(),
            "exactly one packet recovered when packet {lost} was lost, got {} ",
            recovered.len()
        );
        assert_eq!(
            bytes_of(&media[lost]),
            bytes_of(&recovered[0]),
            "packet {lost} recovered byte-identically"
        );
    }
}

// ---------------------------------------------------------------------------------------
// The round trip
// ---------------------------------------------------------------------------------------

#[test]
fn a_single_loss_is_recovered_byte_identically() {
    let media = block(100, 5);
    let repair = encode(&media, 2);
    assert_eq!(2, repair.len());

    assert_every_packet_is_recoverable(&media, &repair);
}

/// The decoder XORs the packets it received out of the repair data as they were on the wire, which
/// takes padding of the size the sender chose.
#[test]
fn padded_media_is_recovered_byte_identically() {
    let mut media = block(100, 5);
    for (packet, padding_size) in media.iter_mut().zip([0u8, 1, 4, 100, 255]) {
        packet.header.padding = padding_size != 0;
        packet.header.padding_size = padding_size;
    }
    let repair = encode(&media, 2);

    let received: Vec<_> = media
        .iter()
        .map(|packet| rtp::Packet::unmarshal(&mut &bytes_of(packet)[..]).expect("unmarshal"))
        .collect();
    assert_every_packet_is_recoverable(&received, &repair);
}

#[test]
fn one_repair_packet_covering_the_whole_block_recovers_any_single_loss() {
    let media = block(100, 6);
    let repair = encode(&media, 1);
    assert_eq!(1, repair.len());

    assert_every_packet_is_recoverable(&media, &repair);
}

/// Two repair packets recover two losses — provided the interleaving puts them under different
/// repair packets, which is the whole reason for interleaving.
#[test]
fn two_interleaved_repair_packets_recover_two_consecutive_losses() {
    let media = block(100, 6);
    let repair = encode(&media, 2);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();

    // Lose 101 and 102 — consecutive, so they fall under different repair packets.
    for packet in media
        .iter()
        .filter(|packet| !matches!(packet.header.sequence_number, 101 | 102))
    {
        recovered.extend(decoder.decode(packet.clone()));
    }
    for packet in &repair {
        recovered.extend(decoder.decode(packet.clone()));
    }

    let mut recovered_sequence_numbers: Vec<u16> = recovered
        .iter()
        .map(|packet| packet.header.sequence_number)
        .collect();
    recovered_sequence_numbers.sort_unstable();
    assert_eq!(vec![101, 102], recovered_sequence_numbers);

    for packet in &recovered {
        let original = media
            .iter()
            .find(|m| m.header.sequence_number == packet.header.sequence_number)
            .expect("recovered a packet that was sent");
        assert_eq!(bytes_of(original), bytes_of(packet));
    }
}

/// Two losses under the *same* repair packet cannot both be recovered — that is the limit of the
/// scheme, not a defect, and it is worth pinning so nobody expects otherwise.
#[test]
fn two_losses_under_one_repair_packet_recover_neither() {
    let media = block(100, 6);
    let repair = encode(&media, 2);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();

    // 100 and 102 are both covered by the first repair packet.
    for packet in media
        .iter()
        .filter(|packet| !matches!(packet.header.sequence_number, 100 | 102))
    {
        recovered.extend(decoder.decode(packet.clone()));
    }
    for packet in &repair {
        recovered.extend(decoder.decode(packet.clone()));
    }

    assert!(
        recovered.is_empty(),
        "one repair packet cannot resolve two unknowns, got {:?}",
        recovered
            .iter()
            .map(|p| p.header.sequence_number)
            .collect::<Vec<_>>()
    );
}

// ---------------------------------------------------------------------------------------
// Block shapes
// ---------------------------------------------------------------------------------------

/// A block that needs the second packet mask, so the header grows and the payload moves.
#[test]
fn a_block_using_the_second_packet_mask_round_trips() {
    let media = block(100, 20);
    let repair = encode(&media, 1);

    assert_every_packet_is_recoverable(&media, &repair);
}

/// A block that needs the third packet mask — the draft-03 63-bit one, where a width mistake
/// would silently shift every covered sequence number.
#[test]
fn a_block_using_the_third_packet_mask_round_trips() {
    let media = block(100, 60);
    let repair = encode(&media, 1);

    assert_every_packet_is_recoverable(&media, &repair);
}

#[test]
fn a_block_that_wraps_the_sequence_space_round_trips() {
    let media = block(65_530, 10);
    let repair = encode(&media, 2);

    assert_every_packet_is_recoverable(&media, &repair);
}

/// Payloads of different lengths: the repair payload is sized to the largest, and recovery has to
/// restore each packet's own length rather than the padded one.
#[test]
fn packets_of_different_lengths_are_recovered_at_their_own_length() {
    let media = vec![
        media_packet(100, &[1]),
        media_packet(101, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        media_packet(102, &[7, 7, 7]),
    ];
    let repair = encode(&media, 1);

    assert_every_packet_is_recoverable(&media, &repair);
}

#[test]
fn a_two_packet_block_round_trips() {
    let media = block(100, 2);
    let repair = encode(&media, 1);

    assert_every_packet_is_recoverable(&media, &repair);
}

// ---------------------------------------------------------------------------------------
// What the decoder must not do
// ---------------------------------------------------------------------------------------

#[test]
fn nothing_is_recovered_when_no_packet_was_lost() {
    let media = block(100, 5);
    let repair = encode(&media, 2);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();
    for packet in media.iter().chain(repair.iter()) {
        recovered.extend(decoder.decode(packet.clone()));
    }

    assert!(recovered.is_empty(), "there was nothing to recover");
}

/// A repair packet protecting a different media stream must be ignored: XORing it against this
/// stream's packets would produce convincing rubbish.
#[test]
fn a_repair_packet_for_another_stream_is_ignored() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, 9_999_999);
    let mut recovered = Vec::new();
    for packet in media.iter().skip(1).chain(repair.iter()) {
        recovered.extend(decoder.decode(packet.clone()));
    }

    assert!(recovered.is_empty());
    assert_eq!(0, decoder.pending_repair_packets(), "and it is not held");
}

/// Packets from an unrelated SSRC are neither recovered from nor counted.
#[test]
fn packets_from_an_unrelated_stream_are_ignored() {
    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);

    let mut stray = media_packet(1, &[1, 2, 3]);
    stray.header.ssrc = 12_345;
    assert!(decoder.decode(stray).is_empty());
    assert_eq!(0, decoder.recovered_len());
}

#[test]
fn a_duplicate_media_packet_is_not_counted_twice() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();
    // 101 is lost; 100 arrives twice.
    for packet in [&media[0], &media[0], &media[2], &media[3]] {
        recovered.extend(decoder.decode(packet.clone()));
    }
    assert_eq!(3, decoder.recovered_len(), "the duplicate was not stored");

    for packet in &repair {
        recovered.extend(decoder.decode(packet.clone()));
    }
    assert_eq!(1, recovered.len());
    assert_eq!(bytes_of(&media[1]), bytes_of(&recovered[0]));
}

#[test]
fn a_duplicate_repair_packet_is_not_held_twice() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    decoder.decode(repair[0].clone());
    decoder.decode(repair[0].clone());

    assert_eq!(1, decoder.pending_repair_packets());
}

/// A truncated repair packet must be discarded rather than parsed out of whatever follows it.
#[test]
fn a_truncated_repair_packet_is_discarded() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut truncated = repair[0].clone();
    truncated.payload = repair[0].payload.slice(..10);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    assert!(decoder.decode(truncated).is_empty());
    assert_eq!(0, decoder.pending_repair_packets());
}

/// A repair packet whose payload is shorter than the length it claims to recover cannot rebuild
/// the packet. Zero padding the tail would produce something that parses, passes downstream and
/// renders as corruption — worse than the loss it was meant to repair.
#[test]
fn a_repair_packet_with_a_truncated_payload_recovers_nothing() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    // Keep the header intact and cut the repair payload short.
    let mut truncated = repair[0].clone();
    truncated.payload = repair[0].payload.slice(..repair[0].payload.len() - 3);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();
    for packet in [&media[0], &media[1], &media[3]] {
        recovered.extend(decoder.decode(packet.clone()));
    }
    recovered.extend(decoder.decode(truncated));

    assert!(
        recovered.is_empty(),
        "a corrupted recovery is worse than no recovery"
    );
}

/// A repair packet that has produced its recovery can never produce another, so holding it costs
/// capacity against the retention limit and is rescanned on every later pass.
#[test]
fn a_spent_repair_packet_is_released() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    decoder.decode(repair[0].clone());
    assert_eq!(1, decoder.pending_repair_packets(), "held while it waits");

    // 101 is missing; supplying the rest completes it.
    for packet in [&media[0], &media[2], &media[3]] {
        decoder.decode(packet.clone());
    }

    assert_eq!(
        0,
        decoder.pending_repair_packets(),
        "released once it has done its work"
    );
}

/// The repair packet can arrive before the media it protects — reordering is ordinary, and a
/// decoder that only matched backwards would recover nothing.
#[test]
fn a_repair_packet_arriving_first_still_recovers() {
    let media = block(100, 4);
    let repair = encode(&media, 1);

    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let mut recovered = Vec::new();

    recovered.extend(decoder.decode(repair[0].clone()));
    assert!(recovered.is_empty(), "nothing to work with yet");

    // 102 is lost.
    for packet in [&media[0], &media[1], &media[3]] {
        recovered.extend(decoder.decode(packet.clone()));
    }

    assert_eq!(1, recovered.len());
    assert_eq!(bytes_of(&media[2]), bytes_of(&recovered[0]));
}

/// A packet is rebuilt as it was sent, whatever is added to it after FEC has protected it
/// (webrtc-rs/rtc#438).
#[test]
fn a_packet_is_recovered_as_it_was_sent() {
    use rtc_interceptor::{
        AttributedPacket, FlexFec03ReceiveBuilder, FlexFec03SendBuilder, Interceptor, Packet,
        RTPHeaderExtension, Registry, Slot, StreamInfo, TaggedPacket, TwccReceiverBuilder,
        TwccSenderBuilder,
    };
    use sansio::Protocol;
    use std::time::Instant;

    const TWCC: u8 = 1;
    const ABS_SEND_TIME: u8 = 2;
    const MID: u8 = 3;
    const VIDEO_TIMING: u8 = 4;

    let with_twcc = StreamInfo::default()
        .with_ssrc(MEDIA_SSRC)
        .with_ssrc_fec(REPAIR_SSRC)
        .with_payload_type(96)
        .with_payload_type_fec(REPAIR_PT)
        .with_clock_rate(90_000)
        .with_rtp_header_extensions(
            [
                (
                    TWCC,
                    "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01",
                ),
                (
                    ABS_SEND_TIME,
                    "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time",
                ),
                (MID, "urn:ietf:params:rtp-hdrext:sdes:mid"),
                (
                    VIDEO_TIMING,
                    "http://www.webrtc.org/experiments/rtp-hdrext/video-timing",
                ),
            ]
            .map(|(id, uri)| {
                RTPHeaderExtension::default()
                    .with_uri(uri.to_owned())
                    .with_id(id.into())
            })
            .to_vec(),
        );
    let mut without_twcc = with_twcc.clone();
    without_twcc
        .rtp_header_extensions
        .retain(|extension| extension.id != u16::from(TWCC));
    let tagged = |packet| {
        TaggedPacket::new(
            Instant::now(),
            Default::default(),
            AttributedPacket::new(Packet::Rtp(packet)),
        )
    };
    let rtp = |packet: TaggedPacket| match packet.message.packet {
        Packet::Rtp(packet) => packet,
        other => panic!("{other:?}"),
    };

    // TWCC is negotiated for sending, there is a TWCC sender, and the application adds extensions.
    for (is_negotiated, has_twcc_sender, has_extensions) in [
        (false, false, false),
        (false, false, true),
        (false, true, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ] {
        let context = format!(
            "TWCC negotiated: {is_negotiated}, TWCC sender: {has_twcc_sender}, \
             extensions: {has_extensions}"
        );
        let info = if is_negotiated {
            &with_twcc
        } else {
            &without_twcc
        };
        let encoder = FlexFec03SendBuilder::new()
            .with_num_media_packets(5)
            .with_num_fec_packets(1);
        let mut registry = Registry::new();
        if has_twcc_sender {
            registry = registry.with(Slot::TwccSender, TwccSenderBuilder::new().build());
        }
        registry = registry.with(Slot::FecEncoder, encoder.build());
        let mut sender = registry.build().unwrap();
        sender.bind_local_stream(info);
        // The first block moves the transport-wide numbers away from zero.
        for (i, mut packet) in block(995, 10).into_iter().enumerate() {
            if has_extensions {
                let mut set = |id, value: Vec<u8>| {
                    packet.header.set_extension(id, value.into()).unwrap();
                };
                set(ABS_SEND_TIME, vec![1, 2, i as u8]);
                set(MID, vec![b'0' + i as u8]);
                set(VIDEO_TIMING, (1..=13).collect());
            }
            sender.handle_write(tagged(packet)).unwrap();
        }
        let sent: Vec<_> = std::iter::from_fn(|| sender.poll_write())
            .map(rtp)
            .collect();
        assert_eq!(12, sent.len(), "{context}");
        let lost = sent
            .iter()
            .find(|packet| packet.header.sequence_number == 1002)
            .unwrap();
        // It is the eighth media packet. The repair stream is not bound here, so it has no numbers.
        let number = is_negotiated.then(|| vec![0, if has_twcc_sender { 7 } else { 0 }].into());
        assert_eq!(number, lost.header.get_extension(TWCC), "{context}");
        let arrived = || sent.iter().filter(|packet| *packet != lost).cloned();

        // A receiver of ours, and one that takes the extensions as they come.
        let mut receiver = Registry::new()
            .with(Slot::FecDecoder, FlexFec03ReceiveBuilder::new().build())
            .with(Slot::TwccReceiver, TwccReceiverBuilder::new().build())
            .build()
            .unwrap();
        receiver.bind_remote_stream(info);
        for packet in arrived() {
            receiver.handle_read(tagged(packet)).unwrap();
        }
        let received: Vec<_> = std::iter::from_fn(|| receiver.poll_read())
            .map(rtp)
            .collect();
        assert_eq!(10, received.len(), "{context}");
        let recovered = received
            .iter()
            .find(|packet| packet.header.sequence_number == 1002)
            .unwrap();

        let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
        let recovered_by_other: Vec<_> = arrived().flat_map(|p| decoder.decode(p)).collect();
        assert_eq!(1, recovered_by_other.len(), "{context}");

        // The same bytes but for what is written late, which our receiver has as zero.
        let mut expected = lost.clone();
        for extension in &mut expected.header.extensions {
            let mut payload = extension.payload.to_vec();
            match extension.id {
                TWCC | ABS_SEND_TIME => payload.fill(0),
                VIDEO_TIMING => payload[7..].fill(0),
                _ => {}
            }
            extension.payload = payload.into();
        }
        assert_eq!(bytes_of(&expected), bytes_of(recovered), "{context}");
        let mut other = recovered_by_other[0].clone();
        assert_eq!(lost.payload, other.payload, "{context}");
        assert_eq!(
            lost.header.get_extension(MID),
            other.header.get_extension(MID),
            "{context}"
        );
        other.header.extensions = expected.header.extensions.clone();
        assert_eq!(expected, other, "{context}");
    }
}

/// After FEC has protected a packet, an extension may still be overwritten with a value of the same
/// size. The encoder keeps a transport-wide number that the application has written itself.
#[test]
fn an_extension_may_be_overwritten_after_fec() {
    use rtc_interceptor::{
        AttributedPacket, FlexFec03SendBuilder, Interceptor, Packet, RTPHeaderExtension, Registry,
        Slot, StreamInfo, TaggedPacket,
    };
    use sansio::Protocol;
    use std::time::Instant;

    const TWCC: u8 = 1;
    const OWN: u8 = 2;

    let info = StreamInfo::default()
        .with_ssrc(MEDIA_SSRC)
        .with_ssrc_fec(REPAIR_SSRC)
        .with_payload_type(96)
        .with_payload_type_fec(REPAIR_PT)
        .with_rtp_header_extensions(vec![
            RTPHeaderExtension::default()
                .with_uri(crate::twcc::TRANSPORT_CC_URI.to_owned())
                .with_id(TWCC.into()),
        ]);
    let encoder = FlexFec03SendBuilder::new()
        .with_num_media_packets(5)
        .with_num_fec_packets(1);
    let mut sender = Registry::new()
        .with(Slot::FecEncoder, encoder.build())
        .build()
        .unwrap();
    sender.bind_local_stream(&info);

    let mut sent = Vec::new();
    for mut packet in block(1000, 5) {
        packet
            .header
            .set_extension(TWCC, vec![1, 2].into())
            .unwrap();
        packet.header.set_extension(OWN, vec![0; 4].into()).unwrap();
        let packet = AttributedPacket::new(Packet::Rtp(packet));
        let packet = TaggedPacket::new(Instant::now(), Default::default(), packet);
        sender.handle_write(packet).unwrap();
    }
    while let Some(packet) = sender.poll_write() {
        let Packet::Rtp(mut packet) = packet.message.packet else {
            panic!("only RTP was sent");
        };
        if packet.header.ssrc == MEDIA_SSRC {
            assert_eq!(Some(vec![1, 2].into()), packet.header.get_extension(TWCC));
            packet.header.set_extension(OWN, vec![7; 4].into()).unwrap();
        }
        sent.push(packet);
    }

    let lost = sent.remove(2);
    let mut decoder = FlexFec03Decoder::new(REPAIR_SSRC, MEDIA_SSRC);
    let recovered: Vec<_> = sent.into_iter().flat_map(|p| decoder.decode(p)).collect();
    assert_eq!(1, recovered.len());
    assert_eq!(lost.payload, recovered[0].payload);
}
