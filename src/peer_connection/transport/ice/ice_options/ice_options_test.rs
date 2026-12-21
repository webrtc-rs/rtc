use super::*;
use std::io::Cursor;

const SESSION: &str = "v=0\r\n\
o=- 1 1 IN IP4 0.0.0.0\r\n\
s=-\r\n\
t=0 0\r\n";

const MEDIA: &str = "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n\
c=IN IP4 0.0.0.0\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:0123456789abcdef012345\r\n\
a=mid:0\r\n";

fn description(session_attributes: &str, media_attributes: &str) -> SessionDescription {
    let sdp = format!("{SESSION}{session_attributes}{MEDIA}{media_attributes}");
    SessionDescription::unmarshal(&mut Cursor::new(sdp.as_bytes())).expect("valid SDP")
}

/// `sped` counts at session or media level and among other tokens, and only as a whole token.
#[test]
fn sped_is_read_at_either_level_among_other_tokens() {
    for (session, media, sped) in [
        ("a=ice-options:sped\r\n", "", true),
        ("", "a=ice-options:sped\r\n", true),
        ("", "a=ice-options:trickle sped renomination\r\n", true),
        ("a=ice-options:trickle\r\n", "a=ice-options:sped\r\n", true),
        ("", "", false),
        ("a=ice-options:trickle\r\n", "", false),
        ("", "a=ice-options:speed sped2\r\n", false),
    ] {
        let options = IceOptions::from_description(&description(session, media));
        assert_eq!(
            options.contains(IceOption::Sped),
            sped,
            "{session:?} {media:?}"
        );
    }
}
