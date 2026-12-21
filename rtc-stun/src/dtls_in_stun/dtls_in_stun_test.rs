use super::*;
use crate::attributes::{ATTR_ICE_CONTROLLING, ATTR_PRIORITY, ATTR_USERNAME};
use crate::fingerprint::FINGERPRINT;
use crate::integrity::MessageIntegrity;
use crate::message::{BINDING_REQUEST, TransactionId};
use crate::textattrs::TextAttribute;

// pion/ice piggyback_test.go `fakeDtlsPacket`: a DTLS 1.2 handshake record header plus a payload.
fn fake_dtls_packet(payload: &str) -> DtlsPacket {
    let mut bytes = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(payload.as_bytes());
    DtlsPacket::new(Bytes::from(bytes)).expect("a DTLS handshake record")
}

fn message_with(t: crate::attributes::AttrType, value: &[u8]) -> Message {
    let mut m = Message::new();
    m.add(t, value);
    m.write_header();
    let mut decoded = Message::new();
    decoded
        .unmarshal_binary(&m.raw)
        .expect("a well-formed message");
    decoded
}

fn digests(acks: &AckList) -> Vec<u32> {
    acks.iter().map(|digest| digest.0).collect()
}

// Generated with Python zlib.crc32 (the function Pion's crc32.ChecksumIEEE computes), see
// sped-reference.md 3.2: transaction 01..0c, USERNAME rfrag:lfrag, PRIORITY 0x6e7f00ff,
// ICE-CONTROLLING 0x0102030405060708, ACK [crc("Hello from B")], DATA fakeDtlsPacket("flight"),
// MESSAGE-INTEGRITY keyed with remotepassword-0123456789, FINGERPRINT.
const SPED_BINDING_REQUEST: [u8; 120] = [
    0x00, 0x01, 0x00, 0x64, 0x21, 0x12, 0xa4, 0x42, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x00, 0x06, 0x00, 0x0b, 0x72, 0x66, 0x72, 0x61, 0x67, 0x3a, 0x6c, 0x66,
    0x72, 0x61, 0x67, 0x00, 0x00, 0x24, 0x00, 0x04, 0x6e, 0x7f, 0x00, 0xff, 0x80, 0x2a, 0x00, 0x08,
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xc0, 0x71, 0x00, 0x04, 0x17, 0x01, 0x0e, 0xb5,
    0xc0, 0x70, 0x00, 0x13, 0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x66, 0x6c, 0x69, 0x67, 0x68, 0x74, 0x00, 0x00, 0x08, 0x00, 0x14, 0x07, 0xf9, 0x37, 0x80,
    0xfd, 0xf6, 0x73, 0xaa, 0x51, 0xa8, 0xea, 0x7b, 0x12, 0xd1, 0x78, 0x14, 0x5e, 0x35, 0x97, 0x76,
    0x80, 0x28, 0x00, 0x04, 0x54, 0x1c, 0x1e, 0x01,
];

#[test]
fn test_dtls_packet_requires_a_record_header_and_a_dtls_content_type() {
    let mut twelve = vec![22u8];
    twelve.extend_from_slice(&[0; 11]);
    assert_eq!(
        DtlsPacket::new(Bytes::from(twelve)),
        Err(Error::ErrDtlspacketInvalidLength)
    );
    for first in [0x00u8, 19, 64, 0x40] {
        let mut bytes = vec![first];
        bytes.extend_from_slice(&[0; 12]);
        assert_eq!(
            DtlsPacket::new(Bytes::from(bytes)),
            Err(Error::ErrInvalidContentType),
            "first byte {first}"
        );
    }
    for first in [20u8, 22, 63] {
        let mut bytes = vec![first];
        bytes.extend_from_slice(&[0; 12]);
        assert!(
            DtlsPacket::new(Bytes::from(bytes)).is_ok(),
            "first byte {first}"
        );
    }
}

#[test]
fn test_ack_list_keeps_the_four_newest_distinct_digests() {
    let packets: Vec<_> = (0..5).map(|i| fake_dtls_packet(&format!("p{i}"))).collect();
    let mut acks = AckList::default();
    for packet in &packets {
        acks.record(packet.digest());
        acks.record(packet.digest());
    }
    let expected: Vec<u32> = packets[1..].iter().map(|p| p.digest().0).collect();
    assert_eq!(digests(&acks), expected);
}

#[test]
fn test_ack_decodes_pion_vectors() {
    let m = message_with(ATTR_DTLS_IN_STUN_ACK, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let EmbeddedAck::List(acks) = EmbeddedAck::from_message(&m) else {
        panic!("a list");
    };
    assert_eq!(digests(&acks), [0x01020304, 0x05060708]);

    // Pion's four zero digests: well-formed, and one distinct digest.
    let m = message_with(ATTR_DTLS_IN_STUN_ACK, &[0; 16]);
    let EmbeddedAck::List(acks) = EmbeddedAck::from_message(&m) else {
        panic!("a list");
    };
    assert_eq!(digests(&acks), [0]);

    let m = message_with(ATTR_DTLS_IN_STUN_ACK, &[]);
    assert_eq!(
        EmbeddedAck::from_message(&m),
        EmbeddedAck::List(AckList::default())
    );

    assert_eq!(
        EmbeddedAck::from_message(&message_with(ATTR_PRIORITY, &[0; 4])),
        EmbeddedAck::Absent
    );
}

#[test]
fn test_ack_rejects_partial_digests() {
    for len in [3usize, 17] {
        let m = message_with(ATTR_DTLS_IN_STUN_ACK, &vec![0; len]);
        assert_eq!(
            EmbeddedAck::from_message(&m),
            EmbeddedAck::Malformed,
            "len {len}"
        );
    }
}

#[test]
fn long_ack_lists_are_consumed_in_full_but_outbound_lists_stay_capped() {
    let raw: Vec<_> = [1u32, 2, 3, 4, 5, 1, 6]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect();
    let m = message_with(ATTR_DTLS_IN_STUN_ACK, &raw);
    let EmbeddedAck::List(mut acks) = EmbeddedAck::from_message(&m) else {
        panic!("a sender recommendation is not a receive limit");
    };
    assert_eq!(digests(&acks), [1, 2, 3, 4, 5, 6]);
    let mut out = Message::new();
    acks.add_to(&mut out).unwrap();
    assert_eq!(
        out.get(ATTR_DTLS_IN_STUN_ACK).unwrap(),
        [3u32, 4, 5, 6].map(u32::to_be_bytes).concat()
    );
    acks.record(PacketDigest(7));
    assert_eq!(digests(&acks), [4, 5, 6, 7]);
}

#[test]
fn test_embedded_dtls_distinguishes_absent_empty_and_packet() {
    assert_eq!(
        EmbeddedDtls::from_message(&message_with(ATTR_PRIORITY, &[0; 4])),
        EmbeddedDtls::Absent
    );
    assert_eq!(
        EmbeddedDtls::from_message(&message_with(ATTR_DTLS_IN_STUN, &[])),
        EmbeddedDtls::Empty
    );
    assert_eq!(
        EmbeddedDtls::from_message(&message_with(ATTR_DTLS_IN_STUN, &[1, 2, 3, 4])),
        EmbeddedDtls::Malformed
    );
    let mut not_dtls = vec![0x40u8];
    not_dtls.extend_from_slice(&[0; 20]);
    assert_eq!(
        EmbeddedDtls::from_message(&message_with(ATTR_DTLS_IN_STUN, &not_dtls)),
        EmbeddedDtls::Malformed
    );
    let packet = fake_dtls_packet("flight");
    assert_eq!(
        EmbeddedDtls::from_message(&message_with(ATTR_DTLS_IN_STUN, packet.as_bytes())),
        EmbeddedDtls::Packet(packet)
    );
}

#[test]
fn test_full_binding_request_vector_round_trips() {
    let provider = crypto::default_provider().expect("a built-in crypto provider for tests");
    let mut acks = AckList::default();
    acks.record(fake_dtls_packet("Hello from B").digest());

    let mut m = Message::new();
    m.build(&[
        Box::new(TransactionId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])),
        Box::new(BINDING_REQUEST),
        Box::new(TextAttribute::new(ATTR_USERNAME, "rfrag:lfrag".to_owned())),
    ])
    .unwrap();
    m.add(ATTR_PRIORITY, &0x6e7f00ffu32.to_be_bytes());
    m.add(ATTR_ICE_CONTROLLING, &0x0102030405060708u64.to_be_bytes());
    acks.add_to(&mut m).unwrap();
    fake_dtls_packet("flight").add_to(&mut m).unwrap();
    MessageIntegrity::new_short_term_integrity_with_provider(
        "remotepassword-0123456789".to_owned(),
        provider.crypto(),
    )
    .add_to(&mut m)
    .unwrap();
    FINGERPRINT.add_to(&mut m).unwrap();
    assert_eq!(m.raw, SPED_BINDING_REQUEST);

    let mut decoded = Message::new();
    decoded.unmarshal_binary(&SPED_BINDING_REQUEST).unwrap();
    assert_eq!(
        EmbeddedDtls::from_message(&decoded),
        EmbeddedDtls::Packet(fake_dtls_packet("flight"))
    );
    assert_eq!(EmbeddedAck::from_message(&decoded), EmbeddedAck::List(acks));
}

// Captured from Pion (pion/webrtc#3362 head 0be1c33, pion/ice v5.0.0-rc.7), DTLS 1.2, ICE-lite
// passive answerer: the offerer's Binding request carrying its ClientHello, and the answerer's
// success response carrying its server flight and acknowledging the ClientHello.
const PION_CLIENT_HELLO_REQUEST: &[&str] = &[
    "000101002112a44277c385b76699414683390b9500060021436d774244684d4664746854516855473a5a69474f78557a",
    "4a4e5a48534b47507700000000250000802a000893fa90519eca4ae8002400047effffffc0710000c070009516fefd00",
    "0000000000000000880100007c000000000000007cfefd6b165b2906eeb9522bf94c1ab29c4780e87edbb34c2dcf59a5",
    "9cb3e491997e3800000010c02bc02fcca9cca8c00ac014c02cc03001000042000d001600140403050306030807080408",
    "050806040105010601ff01000100000a00080006001d00170018000b00020100000e0009000600080007000100001700",
    "0000000000080014701de43a87d3f93b4c23da60e7a306635ec2a335802800040bc1fe80",
];
const PION_SERVER_FLIGHT_RESPONSE: &[&str] = &[
    "010102a82112a44277c385b76699414683390b95002000080001e4815e12a443c07100042e9437d2c070026f16fefd00",
    "00000000000000004c020000400000000000000040fefd6b165b290bb46062872ac423f89f1320056202b3e0b222677a",
    "6a915871a6fd3c00c02b00001800170000000e00050002000800ff01000100000b0002010016fefd0000000000000001",
    "01340b00012800010000000001280001250001223082011e3081c5a003020102021101bdc7f64ab2bae9cb636a311ad8",
    "c3e099300a06082a8648ce3d0403023011310f300d06035504031306576562525443301e170d32363132303630373037",
    "32315a170d3237303130363037303732315a3011310f300d060355040313065765625254433059301306072a8648ce3d",
    "020106082a8648ce3d0301070342000487f33d743f44f520ebc8c3e5ea39591961604191626ad42f36e0777482c4b7da",
    "5a78c7b576fc995d11139594bc92cfad4dd52cefddf2457480c5d19e7ae93892300a06082a8648ce3d04030203480030",
    "45022100fc9a4f7779d3429e4971d3dea4193d3230551d77ac869aee50d3d4238e31a09d022056738af9ef3744ee755a",
    "236cfd94447bdc39d76a45ea711a13e0eb40657e62a516fefd0000000000000002007b0c00006f000200000000006f03",
    "001d207a9589d3276e373dcf4e3e521c78fca523228b22b803afa3164a967088b2d7230403004730450220125a806481",
    "c3093ec184bbee31437df345ef2c7a46a2bb5f3d6ff17e4dfbda790221008b15b5422dede8cf6fb4f9b3a0017daa9e07",
    "8f4b7ae4f9e44665191a5850e21416fefd000000000000000300270d00001b000300000000001b020140001404030503",
    "06030807080408050806040105010601000016fefd0000000000000004000c0e00000000040000000000000000080014",
    "d6ce133eb66ae8a60d8097833b1f95dc1a56398d80280004ccc68805",
];
const PION_ANSWERER_PWD: &str = "EOSVCgErjxkFLSPXHbDeaoLthiEVgbeG";

fn from_hex(lines: &[&str]) -> Vec<u8> {
    let hex: String = lines.concat();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn test_pion_capture_decodes_embedded_flights_and_their_acknowledgement() {
    let provider = crypto::default_provider().expect("a built-in crypto provider for tests");
    let mut request = Message::new();
    request
        .unmarshal_binary(&from_hex(PION_CLIENT_HELLO_REQUEST))
        .unwrap();
    MessageIntegrity::check(
        &mut request,
        PION_ANSWERER_PWD.as_bytes(),
        provider.crypto(),
    )
    .unwrap();
    let EmbeddedDtls::Packet(client_hello) = EmbeddedDtls::from_message(&request) else {
        panic!("the request embeds the ClientHello");
    };
    assert_eq!(client_hello.as_bytes().len(), 149);
    assert_eq!(
        EmbeddedAck::from_message(&request),
        EmbeddedAck::List(AckList::default())
    );

    let mut response = Message::new();
    response
        .unmarshal_binary(&from_hex(PION_SERVER_FLIGHT_RESPONSE))
        .unwrap();
    MessageIntegrity::check(
        &mut response,
        PION_ANSWERER_PWD.as_bytes(),
        provider.crypto(),
    )
    .unwrap();
    let EmbeddedDtls::Packet(server_flight) = EmbeddedDtls::from_message(&response) else {
        panic!("the response embeds the server flight");
    };
    assert_eq!(server_flight.as_bytes().len(), 623);
    let EmbeddedAck::List(acks) = EmbeddedAck::from_message(&response) else {
        panic!("the response acknowledges the ClientHello");
    };
    assert_eq!(acks.iter().collect::<Vec<_>>(), [client_hello.digest()]);
}
