//! Compares the stats types with the dictionaries of the W3C webrtc-stats draft.
//!
//! `webrtc_stats_members.txt` has the members of the draft. To move to a newer draft, update that
//! file: the test then names every member that is new, gone, or of another type.

use std::collections::BTreeMap;

const MEMBERS: &str = include_str!("webrtc_stats_members.txt");

const SOURCES: &[&str] = &[
    include_str!("mod.rs"),
    include_str!("certificate.rs"),
    include_str!("codec.rs"),
    include_str!("data_channel.rs"),
    include_str!("ice_candidate.rs"),
    include_str!("ice_candidate_pair.rs"),
    include_str!("media/audio_playout.rs"),
    include_str!("media/audio_source.rs"),
    include_str!("media/media_source.rs"),
    include_str!("media/video_source.rs"),
    include_str!("peer_connection.rs"),
    include_str!("rtp_stream/mod.rs"),
    include_str!("rtp_stream/received/inbound.rs"),
    include_str!("rtp_stream/received/mod.rs"),
    include_str!("rtp_stream/received/remote_inbound.rs"),
    include_str!("rtp_stream/sent/mod.rs"),
    include_str!("rtp_stream/sent/outbound.rs"),
    include_str!("rtp_stream/sent/remote_outbound.rs"),
    include_str!("transport.rs"),
];

/// Members of the draft that are not implemented yet. All are optional.
const MISSING: &[&str] = &["RTCTransportStats.tlsGroup"];

/// Members with a more specific type than the one the IDL type stands for.
const OTHER_TYPES: &[(&str, &str)] = &[
    ("RTCStats.id", "RTCStatsId"),
    ("RTCRtpStreamStats.ssrc", "SSRC"),
    ("RTCRtpStreamStats.kind", "RtpCodecKind"),
    ("RTCMediaSourceStats.kind", "RtpCodecKind"),
    ("RTCAudioPlayoutStats.kind", "RtpCodecKind"),
    ("RTCCodecStats.payloadType", "PayloadType"),
    ("RTCCodecStats.channels", "u16"),
    ("RTCDataChannelStats.dataChannelIdentifier", "StreamId"),
    ("RTCIceCandidateStats.port", "u16"),
    ("RTCIceCandidateStats.relatedPort", "u16"),
    ("RTCIceCandidateStats.priority", "u32"),
];

/// A dictionary: its parent, and the Rust type of each member.
#[derive(Debug, Default, PartialEq)]
struct Dictionary {
    parent: Option<String>,
    members: BTreeMap<String, String>,
}

type Dictionaries = BTreeMap<String, Dictionary>;

fn rust_type<'a>(member: &str, idl_type: &'a str) -> &'a str {
    if let Some((_, other)) = OTHER_TYPES.iter().find(|(name, _)| *name == member) {
        return other;
    }
    match idl_type {
        "DOMString" | "DOMString?" => "String",
        "DOMHighResTimeStamp" => "SystemInstant",
        "boolean" => "bool",
        "double" => "f64",
        "unsigned short" => "u16",
        "unsigned long" => "u32",
        "unsigned long long" => "u64",
        "long long" => "i64",
        "record<DOMString, double>" => "HashMap<String, f64>",
        name if name.starts_with("RTC") => name,
        other => panic!("{member}: no Rust type for {other}"),
    }
}

/// The dictionaries as the draft has them, with the types they should have in Rust.
fn draft() -> Dictionaries {
    let mut dictionaries = Dictionaries::new();
    let mut current = String::new();
    for line in MEMBERS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(member) = line.strip_prefix("  ") else {
            let (name, parent) = match line.split_once(" < ") {
                Some((name, parent)) => (name, Some(parent.to_owned())),
                None => (line, None),
            };
            current = name.to_owned();
            dictionaries.entry(current.clone()).or_default().parent = parent;
            continue;
        };
        let (name, idl_type) = member.split_once(' ').expect("a name and a type");
        let (name, required) = match name.strip_suffix('!') {
            Some(name) => (name, true),
            None => (name, false),
        };
        let full_name = format!("{current}.{name}");
        if MISSING.contains(&full_name.as_str()) {
            assert!(!required, "{full_name} is required");
            continue;
        }
        let mut rust_type = rust_type(&full_name, idl_type).to_owned();
        if !required {
            rust_type = format!("Option<{rust_type}>");
        }
        dictionaries
            .get_mut(&current)
            .expect("a dictionary comes before its members")
            .members
            .insert(name.to_owned(), rust_type);
    }
    dictionaries
}

/// `snake_case` as `camelCase`, the way `#[serde(rename_all = "camelCase")]` does it.
fn camel_case(name: &str) -> String {
    let mut words = name.split('_');
    let mut camel = words.next().unwrap_or_default().to_owned();
    for word in words {
        let (first, rest) = word.split_at(1);
        camel.push_str(&first.to_ascii_uppercase());
        camel.push_str(rest);
    }
    camel
}

/// The dictionaries as the source code has them: `pub` fields of the `RTC…Stats` structs.
fn implemented() -> Dictionaries {
    let mut dictionaries = Dictionaries::new();
    for source in SOURCES {
        let mut current: Option<(String, Dictionary)> = None;
        let mut attributes = String::new();
        for line in source.lines().map(str::trim) {
            if let Some(name) = line
                .strip_prefix("pub struct ")
                .and_then(|line| line.strip_suffix(" {"))
            {
                current = Some((name.to_owned(), Dictionary::default()));
                attributes.clear();
            } else if line == "}" {
                dictionaries.extend(current.take());
            } else if let Some((name, dictionary)) = &mut current {
                let Some(field) = line.strip_prefix("pub ") else {
                    if !line.starts_with("//") {
                        attributes.push_str(line);
                    }
                    continue;
                };
                let (field, rust_type) = field
                    .strip_suffix(',')
                    .and_then(|field| field.split_once(": "))
                    .expect("a field on one line");
                if attributes.contains("flatten") {
                    dictionary.parent = Some(rust_type.to_owned());
                } else {
                    let field = if attributes.contains("rename = \"type\"") {
                        "type".to_owned()
                    } else {
                        camel_case(field)
                    };
                    let is_optional = rust_type.starts_with("Option<");
                    assert_eq!(
                        attributes.contains("default"),
                        is_optional,
                        "{name}.{field}: an optional member may be left out of the JSON"
                    );
                    // A nullable member is null instead.
                    assert_eq!(
                        attributes.contains("skip_serializing_if = \"Option::is_none\""),
                        is_optional && field != "address",
                        "{name}.{field}: an optional member without a value is not in the JSON"
                    );
                    dictionary.members.insert(field, rust_type.to_owned());
                }
                attributes.clear();
            }
        }
    }
    dictionaries
}

#[test]
fn the_stats_types_have_the_members_of_the_draft() {
    let draft = draft();
    let implemented = implemented();
    assert_eq!(
        draft.keys().collect::<Vec<_>>(),
        implemented.keys().collect::<Vec<_>>()
    );
    let mut differences = vec![];
    for (name, expected) in &draft {
        let actual = &implemented[name];
        assert_eq!(expected.parent, actual.parent, "the parent of {name}");
        for (member, rust_type) in &expected.members {
            match actual.members.get(member) {
                None => differences.push(format!("{name}.{member} is missing")),
                Some(other) if other != rust_type => {
                    differences.push(format!("{name}.{member} is {other}, not {rust_type}"))
                }
                Some(_) => {}
            }
        }
        for member in actual.members.keys() {
            if !expected.members.contains_key(member) {
                differences.push(format!("{name}.{member} is not in the draft"));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}
