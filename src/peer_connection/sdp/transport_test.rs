//! The attributes of a remote description that are about its transport.

use super::*;

fn fingerprint(algorithm: &str, value: &str) -> RTCDtlsFingerprint {
    RTCDtlsFingerprint {
        algorithm: algorithm.to_owned(),
        value: value.to_owned(),
    }
}

/// A description with these lines at session level and in each of its sections. A section is
/// rejected if its first line is "rejected".
fn description_with(session: &[&str], sections: &[&[&str]]) -> SessionDescription {
    let attributes = |lines: &[&str]| -> Vec<Attribute> {
        lines
            .iter()
            .filter(|line| **line != "rejected")
            .map(|line| {
                let (key, value) = line.split_once(':').unwrap_or((line, ""));
                let value = (!value.is_empty()).then(|| value.to_owned());
                Attribute::new(key.to_owned(), value)
            })
            .collect()
    };
    SessionDescription::default()
        .with_attributes(attributes(session))
        .with_media_descriptions(
            sections
                .iter()
                .map(|lines| {
                    MediaDescription::default()
                        .with_media_name(
                            MediaName::default()
                                .with_media("audio".to_owned())
                                .with_port(RangedPort::default().with_value(
                                    if lines.first() == Some(&"rejected") {
                                        0
                                    } else {
                                        9
                                    },
                                )),
                        )
                        .with_attributes(attributes(lines))
                })
                .collect(),
        )
}

/// RFC 8122 section 5: a session-level fingerprint is for the sections without their own.
#[test]
fn a_section_fingerprint_goes_before_that_of_the_session() -> Result<()> {
    const X: &str = "fingerprint:sha-256 AA:01";
    const Y: &str = "fingerprint:sha-256 BB:02";
    let (x, y) = (
        fingerprint("sha-256", "aa:01"),
        fingerprint("sha-256", "bb:02"),
    );

    for (session, sections, expected) in [
        (&[X][..], &[&[Y][..]][..], &y),
        (&[X], &[&[], &[]], &x),
        // The other section has no transport of its own.
        (&[X], &[&[Y], &[]], &y),
        (&["group:BUNDLE b", X], &[&["mid:a"], &["mid:b", Y]], &y),
        // A disabled section has no transport either.
        (&[], &[&["rejected", X], &[Y]], &y),
        (&[], &[&["fingerprint:SHA-256 aa:01"], &[X]], &x),
        (&[], &[&["fingerprint:sha-512 CC:03", X], &[X]], &x),
    ] {
        let desc = description_with(session, sections);
        assert_eq!(
            extract_fingerprints(&desc)?,
            std::slice::from_ref(expected),
            "{session:?} {sections:?}"
        );
    }

    // Any of several certificates will do.
    let both = description_with(&[], &[&[X, Y]]);
    assert_eq!(extract_fingerprints(&both)?, [x, y]);

    // Sections of one transport cannot have different certificates.
    for (session, sections) in [(&[][..], &[&[X][..], &[Y]][..]), (&[X], &[&[], &[Y]])] {
        assert_eq!(
            extract_fingerprints(&description_with(session, sections)),
            Err(Error::ErrSessionDescriptionConflictingFingerprints),
            "{session:?} {sections:?}"
        );
    }
    Ok(())
}

/// RFC 4145 section 4: `a=setup` is a session-level or a media-level attribute.
#[test]
fn the_setup_role_is_that_of_the_transport() {
    for (session, sections, expected) in [
        (&[][..], &[&["setup:active"][..]][..], Some("active")),
        (&["setup:active"], &[&[]], Some("active")),
        (&["setup:active"], &[&["setup:passive"]], Some("passive")),
        (
            &[],
            &[&["rejected", "setup:active"], &["setup:passive"]],
            Some("passive"),
        ),
        (
            &["group:BUNDLE b a"],
            &[&["mid:a", "setup:active"], &["mid:b", "setup:passive"]],
            Some("passive"),
        ),
        (&[], &[&[], &["setup:passive"]], Some("passive")),
        (&[], &[&[]], None),
    ] {
        let desc = description_with(session, sections);
        assert_eq!(
            get_connection_setup(&desc),
            expected,
            "{session:?} {sections:?}"
        );
    }
}

/// RFC 8866 section 6.7: a session-level direction is the default of the sections, and
/// `sendrecv` that of the session.
#[test]
fn a_section_without_a_direction_has_that_of_the_session() {
    for (session, section, expected) in [
        (&[][..], &[][..], RTCRtpTransceiverDirection::Sendrecv),
        (&["sendonly"], &[], RTCRtpTransceiverDirection::Sendonly),
        (
            &["sendonly"],
            &["inactive"],
            RTCRtpTransceiverDirection::Inactive,
        ),
    ] {
        let desc = description_with(session, &[section]);
        assert_eq!(
            get_peer_direction(&desc, &desc.media_descriptions[0]),
            expected,
            "{session:?} {section:?}"
        );
    }
}

/// Which sections of an offer the one transport is for, and whose it is.
#[test]
fn an_offer_is_reduced_to_one_transport() {
    // A section is not usable if it has an `a=unusable` line. Expected is the group, or the section
    // that is left without one.
    for (session, sections, expected) in [
        (&[][..], &[&["mid:a"][..], &["mid:b"]][..], "a"),
        (&[], &[&["mid:a", "unusable"], &["mid:b"]], "b"),
        (&[], &[&["rejected", "mid:a"], &["mid:b"]], "b"),
        (&[], &[&["mid:a", "unusable"]], "a"),
        (&[], &[&["rejected", "mid:a"]], ""),
        // Only for a group.
        (
            &[],
            &[&["rejected", "mid:a", "bundle-only"], &["mid:b"]],
            "b",
        ),
        (
            &["group:BUNDLE b a"],
            &[&["mid:a"], &["mid:b"], &["mid:c"]],
            "BUNDLE b a",
        ),
        (
            &["group:BUNDLE a b"],
            &[&["mid:a", "unusable"], &["mid:b"]],
            "BUNDLE b a",
        ),
        (
            &["group:BUNDLE a b"],
            &[&["rejected", "mid:a", "bundle-only"], &["mid:b"]],
            "BUNDLE b a",
        ),
        // A bundle-only section has no transport to tag.
        (
            &["group:BUNDLE a b"],
            &[
                &["mid:a", "unusable"],
                &["rejected", "mid:b", "bundle-only"],
            ],
            "a",
        ),
        (
            &["group:BUNDLE a b"],
            &[
                &["mid:a", "unusable"],
                &["rejected", "mid:b", "bundle-only"],
                &["mid:c"],
            ],
            "c",
        ),
        (
            &["group:BUNDLE b"],
            &[&["rejected", "mid:b", "bundle-only"]],
            "",
        ),
        // A group without a section that can be tagged is none.
        (
            &["group:BUNDLE a", "group:BUNDLE b"],
            &[&["rejected", "mid:a"], &["mid:b"]],
            "BUNDLE b",
        ),
        (
            &["group:BUNDLE a"],
            &[&["rejected", "mid:a"], &["mid:b"]],
            "b",
        ),
    ] {
        let reduced = with_one_transport(description_with(session, sections), |media| {
            media.attribute("unusable").is_none()
        });
        let context = format!("{session:?} {sections:?}");
        let expected_mids: Vec<&str> = expected
            .split_whitespace()
            .filter(|word| *word != "BUNDLE")
            .collect();
        for (media, lines) in reduced.media_descriptions.iter().zip(sections) {
            let mid = get_mid_value(media).unwrap().as_str();
            let was_rejected = lines[0] == "rejected" && !lines.contains(&"bundle-only");
            assert_eq!(
                !media.is_rejected(),
                expected_mids.contains(&mid) && !was_rejected,
                "{mid}: {context}"
            );
        }
        let group = get_bundle_group(&reduced).map(String::as_str);
        let expected_group = expected.starts_with("BUNDLE").then_some(expected);
        assert_eq!(group, expected_group, "{context}");
        let transport = get_transport_section(&reduced).and_then(get_mid_value);
        assert_eq!(
            transport.map(String::as_str),
            expected_mids.first().copied(),
            "{context}"
        );
    }
}
