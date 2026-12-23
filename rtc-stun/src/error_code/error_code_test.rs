use super::*;

#[test]
fn test_display_valid_utf8() {
    let code = ErrorCodeAttribute {
        code: ErrorCode(401),
        reason: b"Unauthorized".to_vec(),
    };
    assert_eq!(format!("{}", code), "401: Unauthorized");
}

#[test]
fn test_display_invalid_utf8_does_not_panic() {
    let code = ErrorCodeAttribute {
        code: ErrorCode(401),
        reason: vec![0xc0, 0xaf],
    };
    let result = format!("{}", code);
    assert_eq!(result, "401: \u{FFFD}\u{FFFD}");
}

/// Decodes an ERROR-CODE attribute with this value.
fn decode(value: &[u8]) -> (Result<()>, ErrorCodeAttribute) {
    let mut m = Message::new();
    m.add(ATTR_ERROR_CODE, value);
    m.write_header();
    let mut attr = ErrorCodeAttribute {
        code: ErrorCode(999),
        reason: b"untouched".to_vec(),
    };
    let result = attr.get_from(&m);
    (result, attr)
}

/// RFC 8489 §14.8: "Receivers MUST ignore" the Reserved bits, the first two bytes and all but
/// the low three bits of the Class byte.
#[test]
fn reserved_bits_are_ignored() {
    let (result, attr) = decode(&[0xff, 0xff, 0xf8 | 4, 1, b'U']);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(attr.code, CODE_UNAUTHORIZED);
    assert_eq!(attr.reason, b"U");
}

/// RFC 8489 §14.8: the code is 300 to 699.
#[test]
fn the_ends_of_the_stun_range_decode() {
    for (class, number, code) in [(3u8, 0u8, 300u16), (6, 99, 699)] {
        let (result, attr) = decode(&[0, 0, class, number]);
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(attr.code, ErrorCode(code));
    }
}

/// RFC 8489 §14.8: the Class "MUST be between 3 and 6" and the Number "MUST be between 0 and
/// 99". Anything else is refused and leaves the attribute as it was.
#[test]
fn a_class_or_number_outside_the_stun_range_is_refused() {
    for (class, number) in [
        (0u8, 0u8),
        (2, 99),
        (7, 0),
        (7, 1),
        (3, 100),
        (4, 150),
        (6, 255),
    ] {
        let (result, attr) = decode(&[0, 0, class, number, b'x']);
        assert_eq!(
            result,
            Err(Error::ErrStunErrorCodeOutOfRange { class, number }),
            "class {class} number {number}"
        );
        assert_eq!(attr.code, ErrorCode(999));
        assert_eq!(attr.reason, b"untouched");
    }
}

/// A code can be set by itself if it has a reason phrase.
#[test]
fn known_codes_have_a_reason() {
    let mut m = Message::new();
    CODE_STALE_NONCE.add_to(&mut m).unwrap();
    let mut attr = ErrorCodeAttribute::default();
    attr.get_from(&m).unwrap();
    assert_eq!(attr.to_string(), "438: Stale Nonce");
    assert_eq!(CODE_STALE_NONCE.reason(), Some("Stale Nonce"));

    let unknown = ErrorCode(499);
    assert_eq!(unknown.reason(), None);
    assert_eq!(unknown.add_to(&mut m), Err(Error::ErrNoDefaultReason));
}
