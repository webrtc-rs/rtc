//! An ICE restart changes both the username fragment and the password (RFC 8445 section 9). The
//! application can provide them, for the first generation and for each restart.

use anyhow::Result;
use rtc::peer_connection::configuration::RTCOfferOptions;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::shared::error::Error;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const UFRAG: &str = "pinnedufrag";
const PWD: &str = "pinnedPasswordForTestingOnly";

fn peer(settings: SettingEngineBuilder) -> Result<RTCPeerConnection> {
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_setting_engine(settings.build())
        .build(Instant::now())?;
    pc.create_data_channel("data", None)?;
    Ok(pc)
}

fn pinned(ufrag: &str, pwd: &str) -> SettingEngineBuilder {
    SettingEngineBuilder::new().with_ice_credentials(ufrag.into(), pwd.into())
}

/// The username fragment and the password in `desc`.
fn credentials(desc: &RTCSessionDescription) -> [String; 2] {
    ["a=ice-ufrag:", "a=ice-pwd:"].map(|key| {
        let value = desc.sdp.lines().find_map(|line| line.strip_prefix(key));
        value.unwrap_or_default().to_owned()
    })
}

/// Returns the credentials of the offerer and of the answerer.
fn negotiate(
    offerer: &mut RTCPeerConnection,
    answerer: &mut RTCPeerConnection,
    ice_restart: bool,
) -> Result<[[String; 2]; 2]> {
    let now = Instant::now();
    let offer = offerer.create_offer(Some(
        RTCOfferOptions::default().with_ice_restart(ice_restart),
    ))?;
    offerer.set_local_description(now, offer.clone())?;
    answerer.set_remote_description(now, offer.clone())?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(now, answer.clone())?;
    offerer.set_remote_description(now, answer.clone())?;
    Ok([credentials(&offer), credentials(&answer)])
}

/// Returns the credentials of `pc`, which offers or answers.
fn round(
    pc: &mut RTCPeerConnection,
    other: &mut RTCPeerConnection,
    offers: bool,
    ice_restart: bool,
) -> Result<[String; 2]> {
    let [offerer, answerer] = match offers {
        true => negotiate(pc, other, ice_restart)?,
        false => negotiate(other, pc, ice_restart)?,
    };
    Ok(if offers { offerer } else { answerer })
}

#[test]
fn a_restart_changes_pinned_credentials() -> Result<()> {
    for (ufrag, pwd) in [(UFRAG, PWD), (UFRAG, ""), ("", PWD), ("", "")] {
        for offers in [true, false] {
            let context = format!("{ufrag:?} {pwd:?}, offers: {offers}");
            let mut pc = peer(pinned(ufrag, pwd))?;
            let mut other = peer(SettingEngineBuilder::new())?;

            let first = round(&mut pc, &mut other, offers, false)?;
            for (value, pin) in first.iter().zip([ufrag, pwd]) {
                assert!(!value.is_empty(), "{context}");
                assert!(pin.is_empty() || value == pin, "{context}: {value}");
            }
            let same = round(&mut pc, &mut other, offers, false)?;
            assert_eq!(same, first, "{context}: no restart");
            let second = round(&mut pc, &mut other, offers, true)?;
            let third = round(&mut pc, &mut other, offers, true)?;
            for i in 0..2 {
                assert_ne!(first[i], second[i], "{context}");
                assert_ne!(second[i], third[i], "{context}");
                assert_ne!(first[i], third[i], "{context}");
            }
        }
    }
    Ok(())
}

#[test]
fn the_application_provides_the_credentials_of_each_restart() -> Result<()> {
    for offers in [true, false] {
        let count = Arc::new(Mutex::new(0));
        let calls = count.clone();
        let settings = pinned(UFRAG, PWD).with_ice_restart_credentials(move || {
            let mut calls = calls.lock().unwrap();
            *calls += 1;
            // The password of the third one is left to be generated.
            match *calls {
                3 => (format!("ufrag{calls}"), String::new()),
                _ => (format!("ufrag{calls}"), format!("{PWD}{calls}")),
            }
        });
        let mut pc = peer(settings)?;
        let mut other = peer(SettingEngineBuilder::new())?;

        let first = round(&mut pc, &mut other, offers, false)?;
        assert_eq!(first, [UFRAG, PWD]);
        assert_eq!(round(&mut pc, &mut other, offers, false)?, first);
        assert_eq!(*count.lock().unwrap(), 0, "nothing restarted");
        for n in 1..=2 {
            let expected = [format!("ufrag{n}"), format!("{PWD}{n}")];
            assert_eq!(round(&mut pc, &mut other, offers, true)?, expected);
            assert_eq!(round(&mut pc, &mut other, offers, false)?, expected);
            assert_eq!(*count.lock().unwrap(), n, "once for each restart");
        }
        let [ufrag, pwd] = round(&mut pc, &mut other, offers, true)?;
        assert_eq!(ufrag, "ufrag3");
        assert!(pwd.len() >= 16 && !pwd.starts_with(PWD), "{pwd}");
    }
    Ok(())
}

/// What the application provides can be unusable. Then there is no restart, and all stays.
#[test]
fn unusable_credentials_are_refused() -> Result<()> {
    for (ufrag, pwd, expected) in [
        (
            UFRAG,
            "anotherPasswordForTesting",
            Error::ErrIceRestartCredentialsUnchanged,
        ),
        ("another", PWD, Error::ErrIceRestartCredentialsUnchanged),
        // RFC 8839 section 5.4: 4 to 32 and 22 to 256 characters, of 6 bits each.
        (&*"u".repeat(3), "", Error::ErrLocalUfragInsufficientBits),
        (&*"u".repeat(33), "", Error::ErrInvalidIceCredentials),
        ("", &*"p".repeat(21), Error::ErrLocalPwdInsufficientBits),
        ("", &*"p".repeat(257), Error::ErrInvalidIceCredentials),
        ("another:", "", Error::ErrInvalidIceCredentials),
        ("another\r\n", "", Error::ErrInvalidIceCredentials),
        ("anöther", "", Error::ErrInvalidIceCredentials),
        (
            "",
            "another_password_for_testing",
            Error::ErrInvalidIceCredentials,
        ),
    ] {
        for offers in [true, false] {
            let next = Arc::new(Mutex::new((ufrag.to_owned(), pwd.to_owned())));
            let provided = next.clone();
            let settings = pinned(UFRAG, PWD)
                .with_ice_restart_credentials(move || provided.lock().unwrap().clone());
            let mut pc = peer(settings)?;
            let mut other = peer(SettingEngineBuilder::new())?;
            round(&mut pc, &mut other, offers, false)?;

            let now = Instant::now();
            let good = ("good".to_owned(), "goodPasswordForTesting".to_owned());
            let after = if offers {
                pc.restart_ice();
                assert_eq!(pc.create_offer(None).unwrap_err(), expected);
                // It is still to be done.
                *next.lock().unwrap() = good;
                round(&mut pc, &mut other, true, false)?
            } else {
                let options = RTCOfferOptions::default().with_ice_restart(true);
                let offer = other.create_offer(Some(options))?;
                other.set_local_description(now, offer.clone())?;
                let descriptions = |pc: &RTCPeerConnection| {
                    let remote = pc.remote_description().map(|desc| desc.sdp.clone());
                    (remote, pc.local_description().map(|desc| desc.sdp))
                };
                let before = descriptions(&pc);
                let refused = pc.set_remote_description(now, offer.clone());
                assert_eq!(refused.unwrap_err(), expected);
                assert_eq!(descriptions(&pc), before);

                *next.lock().unwrap() = good;
                pc.set_remote_description(now, offer)?;
                credentials(&pc.create_answer(None)?)
            };
            assert_eq!(after, ["good", "goodPasswordForTesting"]);
        }
    }
    Ok(())
}

/// The shortest and the longest credentials, with every kind of character (RFC 8839 section 5.4).
#[test]
fn credentials_of_any_allowed_length_are_used() -> Result<()> {
    for (ufrag, pwd) in [
        ("aZ+/".to_owned(), "aZ09+/".repeat(4)[..22].to_owned()),
        ("aZ+/".repeat(8), "aZ+/".repeat(64)),
    ] {
        for offers in [true, false] {
            let provided = (ufrag.clone(), pwd.clone());
            let settings =
                SettingEngineBuilder::new().with_ice_restart_credentials(move || provided.clone());
            let mut pc = peer(settings)?;
            let mut other = peer(SettingEngineBuilder::new())?;
            round(&mut pc, &mut other, offers, false)?;
            let after = round(&mut pc, &mut other, offers, true)?;
            assert_eq!(after, [ufrag.as_str(), pwd.as_str()]);
        }
    }
    Ok(())
}

/// The option has no effect on an initial offer (RFC 9429 section 5.2.3.1).
#[test]
fn an_initial_offer_does_not_restart() -> Result<()> {
    let settings = pinned(UFRAG, PWD).with_ice_restart_credentials(|| panic!("nothing to restart"));
    let mut pc = peer(settings)?;
    let offer = pc.create_offer(Some(RTCOfferOptions::default().with_ice_restart(true)))?;
    assert_eq!(credentials(&offer), [UFRAG, PWD]);
    Ok(())
}
