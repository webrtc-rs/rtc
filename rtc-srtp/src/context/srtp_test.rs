use super::*;
use bytes::BytesMut;
use shared::marshal::*;

/// The built-in provider, for tests only. Library code never resolves a default: every public
/// constructor takes the provider from its caller.
fn test_crypto_provider() -> std::sync::Arc<dyn crypto::RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider must be enabled for tests")
}

use bytes::Bytes;
use lazy_static::lazy_static;

struct RTPTestCase {
    sequence_number: u16,
    encrypted: Bytes,
}

lazy_static! {
    static ref RTP_TEST_CASE_DECRYPTED: Bytes = Bytes::from_static(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05]);
    static ref RTP_TEST_CASES: Vec<RTPTestCase> = vec![
        RTPTestCase {
            sequence_number: 5000,
            encrypted: Bytes::from_static(&[
                0x6d, 0xd3, 0x7e, 0xd5, 0x99, 0xb7, 0x2d, 0x28, 0xb1, 0xf3, 0xa1, 0xf0, 0xc, 0xfb,
                0xfd, 0x8
            ]),
        },
        RTPTestCase {
            sequence_number: 5001,
            encrypted: Bytes::from_static(&[
                0xda, 0x47, 0xb, 0x2a, 0x74, 0x53, 0x65, 0xbd, 0x2f, 0xeb, 0xdc, 0x4b, 0x6d, 0x23,
                0xf3, 0xde
            ]),
        },
        RTPTestCase {
            sequence_number: 5002,
            encrypted: Bytes::from_static(&[
                0x6e, 0xa7, 0x69, 0x8d, 0x24, 0x6d, 0xdc, 0xbf, 0xec, 0x2, 0x1c, 0xd1, 0x60, 0x76,
                0xc1, 0x0e
            ]),
        },
        RTPTestCase {
            sequence_number: 5003,
            encrypted: Bytes::from_static(&[
                0x24, 0x7e, 0x96, 0xc8, 0x7d, 0x33, 0xa2, 0x92, 0x8d, 0x13, 0x8d, 0xe0, 0x76, 0x9f,
                0x08, 0xdc
            ]),
        },
        RTPTestCase {
            sequence_number: 5004,
            encrypted: Bytes::from_static(&[
                0x75, 0x43, 0x28, 0xe4, 0x3a, 0x77, 0x59, 0x9b, 0x2e, 0xdf, 0x7b, 0x12, 0x68, 0x0b,
                0x57, 0x49
            ]),
        },
        RTPTestCase{
            sequence_number: 65535, // upper boundary
            encrypted: Bytes::from_static(&[
                0xaf, 0xf7, 0xc2, 0x70, 0x37, 0x20, 0x83, 0x9c, 0x2c, 0x63, 0x85, 0x15, 0x0e, 0x44,
                0xca, 0x36
            ]),
        },
    ];
}

fn build_test_context() -> Result<Context> {
    let master_key = Bytes::from_static(&[
        0x0d, 0xcd, 0x21, 0x3e, 0x4c, 0xbc, 0xf2, 0x8f, 0x01, 0x7f, 0x69, 0x94, 0x40, 0x1e, 0x28,
        0x89,
    ]);
    let master_salt = Bytes::from_static(&[
        0x62, 0x77, 0x60, 0x38, 0xc0, 0x6d, 0xc9, 0x41, 0x9f, 0x6d, 0xd9, 0x43, 0x3e, 0x7c,
    ]);

    Context::new(
        &master_key,
        &master_salt,
        ProtectionProfile::Aes128CmHmacSha1_80,
        None,
        None,
        test_crypto_provider().crypto(),
    )
}

#[test]
fn test_rtp_invalid_auth() -> Result<()> {
    let master_key = Bytes::from_static(&[
        0x0d, 0xcd, 0x21, 0x3e, 0x4c, 0xbc, 0xf2, 0x8f, 0x01, 0x7f, 0x69, 0x94, 0x40, 0x1e, 0x28,
        0x89,
    ]);
    let invalid_salt = Bytes::from_static(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);

    let mut encrypt_context = build_test_context()?;
    let mut invalid_context = Context::new(
        &master_key,
        &invalid_salt,
        ProtectionProfile::Aes128CmHmacSha1_80,
        None,
        None,
        test_crypto_provider().crypto(),
    )?;

    for test_case in &*RTP_TEST_CASES {
        let pkt = rtp::Packet {
            header: rtp::Header {
                version: 2,
                sequence_number: test_case.sequence_number,
                ..Default::default()
            },
            payload: RTP_TEST_CASE_DECRYPTED.clone(),
        };

        let pkt_raw = pkt.marshal()?;
        let out = encrypt_context.encrypt_rtp(&pkt_raw)?;

        let result = invalid_context.decrypt_rtp(&out);
        assert!(
            result.is_err(),
            "Managed to decrypt with incorrect salt for packet with SeqNum: {}",
            test_case.sequence_number
        );
    }

    Ok(())
}

#[test]
fn test_rtp_lifecyle() -> Result<()> {
    let mut encrypt_context = build_test_context()?;
    let mut decrypt_context = build_test_context()?;
    let auth_tag_len = ProtectionProfile::Aes128CmHmacSha1_80.rtp_auth_tag_len();

    for test_case in RTP_TEST_CASES.iter() {
        let decrypted_pkt = rtp::Packet {
            header: rtp::Header {
                sequence_number: test_case.sequence_number,
                ..Default::default()
            },
            payload: RTP_TEST_CASE_DECRYPTED.clone(),
        };

        // The test vectors were made with version 0 headers, which are not accepted when parsing.
        let header = &decrypted_pkt.header;
        let decrypted_raw = decrypted_pkt.marshal()?;

        let encrypted_pkt = rtp::Packet {
            header: rtp::Header {
                sequence_number: test_case.sequence_number,
                ..Default::default()
            },
            payload: test_case.encrypted.clone(),
        };

        let encrypted_raw = encrypted_pkt.marshal()?;
        let actual_encrypted = encrypt_context.encrypt_rtp_with_header(&decrypted_raw, header)?;
        assert_eq!(
            actual_encrypted, encrypted_raw,
            "RTP packet with SeqNum invalid encryption: {}",
            test_case.sequence_number
        );

        let actual_decrypted = decrypt_context.decrypt_rtp_with_header(&encrypted_raw, header)?;
        assert_ne!(
            encrypted_raw[..encrypted_raw.len() - auth_tag_len].to_vec(),
            actual_decrypted,
            "DecryptRTP improperly encrypted in place"
        );

        assert_eq!(
            actual_decrypted, decrypted_raw,
            "RTP packet with SeqNum invalid decryption: {}",
            test_case.sequence_number,
        )
    }

    Ok(())
}

//TODO: BenchmarkEncryptRTP
//TODO: BenchmarkEncryptRTPInPlace
//TODO: BenchmarkDecryptRTP

const ALL_PROFILES: [ProtectionProfile; 6] = [
    ProtectionProfile::Aes128CmHmacSha1_80,
    ProtectionProfile::Aes128CmHmacSha1_32,
    ProtectionProfile::Aes256CmHmacSha1_80,
    ProtectionProfile::Aes256CmHmacSha1_32,
    ProtectionProfile::AeadAes128Gcm,
    ProtectionProfile::AeadAes256Gcm,
];

fn context_for(profile: ProtectionProfile) -> Result<Context> {
    Context::new(
        &vec![1; profile.key_len()],
        &vec![2; profile.salt_len()],
        profile,
        None,
        None,
        test_crypto_provider().crypto(),
    )
}

/// The payload of an SRTP packet starts where its header extension block ends, however much of the
/// block is padding or was ignored.
#[test]
fn test_rtp_payload_offset_with_extension_block() -> Result<()> {
    const HEADER: [u8; 12] = [0x90, 0x60, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2];
    const MEDIA: &[u8] = b"AUDIO_DATA";
    let blocks: &[&[u8]] = &[
        &[0xBE, 0xDE, 0, 0],
        &[0xBE, 0xDE, 0, 1, 0x10, 0xAA, 0x20, 0xBB],
        // padded by more than a word
        &[0xBE, 0xDE, 0, 2, 0x10, 0xAA, 0, 0, 0, 0, 0, 0],
        &[0x10, 0x00, 0, 2, 1, 1, 0xAA, 0, 0, 0, 0, 0],
        // terminated by reserved ID 15, and by ID 0 with a length
        &[0xBE, 0xDE, 0, 2, 0x10, 0xAA, 0xF0, 1, 2, 3, 4, 5],
        &[0xBE, 0xDE, 0, 2, 0x03, 0xAA, 0xBB, 1, 2, 3, 4, 5],
        // not RFC 8285
        &[0x12, 0x34, 0, 1, 0xF0, 0xAA, 0x20, 0xBB],
    ];
    for profile in ALL_PROFILES {
        for block in blocks {
            let packet = [&HEADER, *block, MEDIA].concat();
            let payload_offset = HEADER.len() + block.len();

            let encrypted = context_for(profile)?.encrypt_rtp(&packet)?;
            assert_eq!(encrypted[..payload_offset], packet[..payload_offset]);
            assert_ne!(
                encrypted[payload_offset..payload_offset + MEDIA.len()],
                *MEDIA
            );

            let decrypted = context_for(profile)?.decrypt_rtp(&encrypted)?;
            assert_eq!(decrypted, packet, "{profile:?} {block:x?}");
            let parsed = rtp::Packet::unmarshal(&mut &decrypted[..])?;
            assert_eq!(parsed.payload, MEDIA, "{profile:?} {block:x?}");
            // A packet that was received can be sent on.
            context_for(profile)?.encrypt_rtp(&parsed.marshal()?)?;
        }
    }
    Ok(())
}

/// An extension element past the end of its block used to move the payload offset into, or past,
/// the payload: part of the payload was sent in the clear, or the GCM profiles panicked.
#[test]
fn test_rtp_extension_past_its_block_is_an_error() -> Result<()> {
    let header = [
        0x90, 0x60, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0xBE, 0xDE, 0, 1, 0x17, 0xAA, 0xBB, 0xCC,
    ];
    for profile in ALL_PROFILES {
        for payload_len in [0, 1, 5, 8, 40] {
            let packet = [&header[..], &vec![7; payload_len]].concat();
            let mut context = context_for(profile)?;
            assert!(context.encrypt_rtp(&packet).is_err(), "{profile:?}");
            assert!(context.decrypt_rtp(&packet).is_err(), "{profile:?}");
        }
    }
    Ok(())
}

/// A packet that doesn't authenticate leaves nothing behind: neither state for its SSRC, nor a
/// replay window that keeps genuine packets out.
#[test]
fn test_forged_rtp_is_rejected_without_a_trace() -> Result<()> {
    let packet = |ssrc, sequence_number| {
        rtp::Packet {
            header: rtp::Header {
                version: 2,
                ssrc,
                sequence_number,
                ..Default::default()
            },
            payload: Bytes::from_static(&[0; 40]),
        }
        .marshal()
    };
    for profile in ALL_PROFILES {
        let mut decrypt_context = Context::new(
            &vec![1; profile.key_len()],
            &vec![2; profile.salt_len()],
            profile,
            Some(srtp_replay_protection(64)),
            None,
            test_crypto_provider().crypto(),
        )?;
        for ssrc in 0..1000 {
            let forged = packet(ssrc, 0x4000)?;
            assert!(decrypt_context.decrypt_rtp(&forged).is_err());
        }
        assert!(decrypt_context.srtp_ssrc_states.is_empty(), "{profile:?}");

        let mut encrypt_context = context_for(profile)?;
        // Across a rollover, so that the rollover count has to be tracked too.
        for i in 65_000..66_500u32 {
            let genuine = packet(1, i as u16)?;
            let encrypted = encrypt_context.encrypt_rtp(&genuine)?;
            if i % 100 == 0 {
                let forged = packet(1, (i as u16).wrapping_add(0x7000))?;
                assert!(decrypt_context.decrypt_rtp(&forged).is_err());
            }
            assert_eq!(decrypt_context.decrypt_rtp(&encrypted)?, genuine);
            if i % 100 == 0 {
                assert!(decrypt_context.decrypt_rtp(&encrypted).is_err(), "replayed");
            }
        }
        assert_eq!(decrypt_context.get_roc(1), Some(1));
        assert_eq!(decrypt_context.srtp_ssrc_states.len(), 1);
    }
    Ok(())
}

const MASTER_KEY: &[u8] = &[
    96, 180, 31, 4, 119, 137, 128, 252, 75, 194, 252, 44, 63, 56, 61, 55,
];
const MASTER_SALT: &[u8] = &[247, 26, 49, 94, 99, 29, 79, 94, 5, 111, 252, 216, 62, 195];

/// The in-place and allocating encrypt variants must produce identical packets, and the in-place
/// decrypt must recover the plaintext — for both profiles, byte for byte. Replays and tampered
/// ciphertexts must be rejected exactly like the allocating variants.
#[test]
fn encrypt_and_decrypt_rtp_in_place_matches_allocating() -> Result<()> {
    for profile in [
        ProtectionProfile::Aes128CmHmacSha1_80,
        ProtectionProfile::AeadAes128Gcm,
    ] {
        let mut ctx = Context::new(
            MASTER_KEY,
            &MASTER_SALT[..profile.salt_len().min(MASTER_SALT.len())],
            profile,
            None,
            None,
            test_crypto_provider().crypto(),
        )?;

        let mut plaintext = BytesMut::new();
        plaintext.extend_from_slice(&RTP_TEST_CASE_DECRYPTED);
        plaintext.extend_from_slice(&[0x10; 190]); // a realistic 190-byte payload

        let header = rtp::header::Header {
            sequence_number: 5000,
            timestamp: 5000u32,
            ssrc: 0x1122_3344,
            payload_type: 96,
            marker: true,
            ..Default::default()
        };

        // The allocating reference result.
        let reference = ctx.encrypt_rtp_with_header(&plaintext, &header)?;

        // The in-place result from a fresh context: reserve the tag capacity the way a
        // zero-allocation caller would.
        let mut ctx = Context::new(
            MASTER_KEY,
            &MASTER_SALT[..profile.salt_len().min(MASTER_SALT.len())],
            profile,
            None,
            None,
            test_crypto_provider().crypto(),
        )?;
        let mut packet = BytesMut::with_capacity(plaintext.len() + profile.rtp_auth_tag_len());
        packet.extend_from_slice(&plaintext);
        ctx.encrypt_rtp_with_header_in_place(&mut packet, &header)?;

        assert_eq!(packet, reference, "in-place protect must match allocating");

        // In-place decrypt recovers the plaintext and drops the tag.
        ctx.decrypt_rtp_with_header_in_place(&mut packet, &header)?;
        assert_eq!(packet, plaintext, "in-place unprotect must match plaintext");

        // A replay of the same packet must be rejected, exactly like the allocating variant.
        assert!(
            ctx.decrypt_rtp_with_header_in_place(&mut packet, &header)
                .is_err(),
            "in-place decrypt must reject replays"
        );

        // A tampered ciphertext must fail authentication.
        let mut ctx = Context::new(
            MASTER_KEY,
            &MASTER_SALT[..profile.salt_len().min(MASTER_SALT.len())],
            profile,
            None,
            None,
            test_crypto_provider().crypto(),
        )?;
        let mut packet = BytesMut::with_capacity(plaintext.len() + profile.rtp_auth_tag_len());
        packet.extend_from_slice(&plaintext);
        ctx.encrypt_rtp_with_header_in_place(&mut packet, &header)?;
        let last = packet.len() - 1;
        packet[last] ^= 0xff;
        assert!(
            ctx.decrypt_rtp_with_header_in_place(&mut packet, &header)
                .is_err(),
            "in-place decrypt must reject tampered packets"
        );
    }
    Ok(())
}

/// Mirrors the AEAD bench flow: an extension profile with no extension body, decrypted with the
/// allocating variant. The benches built their headers with version 0 and panicked with
/// `BadVersion`; a protected packet must keep RTP version 2 and decrypt.
#[test]
fn aead_round_trip_keeps_the_rtp_version_with_an_empty_extension() -> Result<()> {
    let profile = ProtectionProfile::AeadAes128Gcm;
    let mut salt = MASTER_SALT.to_vec();
    salt.resize(profile.salt_len(), 0x5a);
    let mut encrypt_ctx = Context::new(
        MASTER_KEY,
        &salt,
        profile,
        None,
        None,
        test_crypto_provider().crypto(),
    )?;
    let mut decrypt_ctx = Context::new(
        MASTER_KEY,
        &salt,
        profile,
        None,
        None,
        test_crypto_provider().crypto(),
    )?;

    let mut pld = bytes::BytesMut::new();
    for i in 0..1200 {
        pld.extend_from_slice(&[i as u8]);
    }
    let pkt = rtp::packet::Packet {
        header: rtp::header::Header {
            version: 2,
            sequence_number: 1,
            timestamp: 1u32,
            ssrc: 0xcafebabe,
            extension_profile: 48862,
            ..Default::default()
        },
        payload: pld.clone().freeze(),
    };
    let raw = pkt.marshal().unwrap();
    let protected = encrypt_ctx.encrypt_rtp(&raw).unwrap();
    assert_eq!(
        protected[0] >> 6,
        2,
        "protected packet must keep RTP version"
    );
    decrypt_ctx.decrypt_rtp(&protected).unwrap();
    Ok(())
}

/// With replay protection on, the in-place decrypt rejects a second copy of a packet it has
/// accepted, for both profiles and both entry points. A copy whose tag fails must not take the
/// genuine packet's place in the replay window: the window only records packets that
/// authenticated (RFC 3711 §3.3).
#[test]
fn in_place_rtp_decrypt_rejects_replays() -> Result<()> {
    use crate::option::{srtcp_replay_protection, srtp_replay_protection};

    for profile in [
        ProtectionProfile::Aes128CmHmacSha1_80,
        ProtectionProfile::AeadAes128Gcm,
    ] {
        let mut salt = MASTER_SALT.to_vec();
        salt.resize(profile.salt_len(), 0x5a);
        let context = |replay_protection: bool| {
            Context::new(
                MASTER_KEY,
                &salt,
                profile,
                replay_protection.then(|| srtp_replay_protection(64)),
                replay_protection.then(|| srtcp_replay_protection(64)),
                test_crypto_provider().crypto(),
            )
        };
        let mut sender = context(false)?;
        let mut receiver = context(true)?;

        for (sequence_number, with_header) in [(7u16, true), (8u16, false)] {
            let header = rtp::header::Header {
                version: 2,
                sequence_number,
                timestamp: 1,
                ssrc: 0x0102_0304,
                payload_type: 96,
                ..Default::default()
            };
            let mut packet = BytesMut::new();
            packet.extend_from_slice(&header.marshal()?);
            packet.extend_from_slice(&[0xab; 64]);
            let plaintext = packet.clone();
            sender.encrypt_rtp_with_header_in_place(&mut packet, &header)?;
            let protected = packet.clone();

            let mut decrypt = |packet: &mut BytesMut| {
                if with_header {
                    receiver.decrypt_rtp_with_header_in_place(packet, &header)
                } else {
                    receiver.decrypt_rtp_in_place(packet)
                }
            };

            let mut tampered = protected.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(
                decrypt(&mut tampered).is_err(),
                "{profile:?}: a tampered packet must fail authentication"
            );

            let mut genuine = protected.clone();
            decrypt(&mut genuine)?;
            assert_eq!(
                genuine, plaintext,
                "{profile:?}: the genuine packet decrypts"
            );

            let mut replayed = protected.clone();
            assert!(
                matches!(
                    decrypt(&mut replayed),
                    Err(Error::SrtpSsrcDuplicated(_, seq)) if seq == sequence_number
                ),
                "{profile:?}: a second copy must be rejected as a replay"
            );
        }
    }
    Ok(())
}
