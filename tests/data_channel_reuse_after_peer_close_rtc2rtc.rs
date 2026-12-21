//! A data channel the peer opens on a stream id it has just closed must not be mistaken for the
//! old channel.
//!
//! When the application has not read everything the old channel received, SCTP holds the peer's
//! stream reset until the last message is read. That read can come from `poll_read`, and the
//! stream loss it causes only becomes `OnClose` through `poll_event`. A driver that writes after
//! reading sends the reset response at once, and the peer may then open its next channel on the
//! same stream id. Its DCEP OPEN arrives through `handle_read`, and used to reach the data channel
//! handler while the old channel was still registered under that id: the old channel answered the
//! OPEN and took the new channel's messages, and the new channel never opened.
//!
//! The peers exchange datagrams in memory, on a virtual clock that advances 1 ms per turn. Each
//! turn, a peer reads everything that reached it, then polls in the order it is given.

use anyhow::Result;
use rtc::data_channel::{RTCDataChannelId, RTCDataChannelInit};
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::message::RTCMessage;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// More than the pipeline takes from SCTP before it waits for the application.
const OLD_MESSAGES: usize = 400;
const NEW_MESSAGES: usize = 5;
/// How long the receiving application leaves the old channel's messages unread after the close.
const READ_DELAY_TURNS: usize = 30;
const MAX_TURNS: usize = 20_000;

#[derive(Clone, Copy, Debug)]
enum Poll {
    Write,
    Event,
    Read,
}

/// What the receiving application observed, in order. Channels are named by label, resolved
/// from the handle once every channel has opened: with reads polled before events, a message of
/// a new channel can come before its `OnOpen`, as for any channel the peer opens.
#[derive(Debug, PartialEq)]
enum Seen {
    Open(String),
    Message(String, String),
    Close(String),
}

#[derive(Debug)]
enum Observed {
    Open(RTCDataChannelId),
    Message(RTCDataChannelId, String),
    Close(RTCDataChannelId),
}

struct Peer {
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    order: [Poll; 3],
    /// Channel labels by handle, as they opened on this side.
    labels: Vec<(RTCDataChannelId, String)>,
    observed: Vec<Observed>,
    reading: bool,
    /// Events are polled only every this many turns.
    event_every: usize,
    turns: usize,
}

impl Peer {
    fn new(
        addr: SocketAddr,
        answering_dtls_role: RTCDtlsRole,
        order: [Poll; 3],
        now: Instant,
    ) -> Result<Self> {
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .build(),
            )
            .build(now)?;
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        Ok(Self {
            pc,
            addr,
            inbox: Vec::new(),
            order,
            labels: Vec::new(),
            observed: Vec::new(),
            reading: true,
            event_every: 1,
            turns: 0,
        })
    }

    fn label(&self, id: RTCDataChannelId) -> String {
        self.labels
            .iter()
            .find(|(open, _)| *open == id)
            .map(|(_, label)| label.clone())
            .unwrap_or_else(|| format!("unopened {id:?}"))
    }

    fn seen(&self) -> Vec<Seen> {
        self.observed
            .iter()
            .map(|observed| match observed {
                Observed::Open(id) => Seen::Open(self.label(*id)),
                Observed::Message(id, text) => Seen::Message(self.label(*id), text.clone()),
                Observed::Close(id) => Seen::Close(self.label(*id)),
            })
            .collect()
    }

    fn new_messages(&self) -> usize {
        self.observed
            .iter()
            .filter(|observed| matches!(observed, Observed::Message(_, text) if text.starts_with("new")))
            .count()
    }

    /// Reads what reached this peer, then polls in its order. `on_event` sees every event.
    fn turn(
        &mut self,
        now: Instant,
        mut on_event: impl FnMut(&mut RTCPeerConnection, &RTCPeerConnectionEvent, Instant) -> Result<()>,
    ) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        self.turns += 1;
        let mut written = Vec::new();
        for step in self.order {
            match step {
                Poll::Write => {
                    while let Some(datagram) = self.pc.poll_write() {
                        written.push(datagram);
                    }
                }
                Poll::Event => {
                    if !self.turns.is_multiple_of(self.event_every) {
                        continue;
                    }
                    while let Some(event) = self.pc.poll_event() {
                        match &event {
                            RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(
                                id,
                            )) => {
                                let label = self
                                    .pc
                                    .data_channel(*id)
                                    .map(|dc| dc.label().to_owned())
                                    .unwrap_or_default();
                                self.labels.push((*id, label));
                                self.observed.push(Observed::Open(*id));
                            }
                            RTCPeerConnectionEvent::OnDataChannel(
                                RTCDataChannelEvent::OnClose(id),
                            ) => {
                                self.observed.push(Observed::Close(*id));
                            }
                            _ => {}
                        }
                        on_event(&mut self.pc, &event, now)?;
                    }
                }
                Poll::Read => {
                    if !self.reading {
                        continue;
                    }
                    while let Some(read) = self.pc.poll_read() {
                        if let RTCMessage::DataChannelMessage(id, message) = read.message {
                            let text = String::from_utf8_lossy(&message.data).into_owned();
                            self.observed.push(Observed::Message(id, text));
                        }
                    }
                }
            }
        }
        Ok(written)
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            self.inbox.push(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: self.addr,
                    peer_addr: from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }
}

/// How the answerer behaves, besides the order it polls in.
#[derive(Clone, Copy)]
struct Receiver {
    /// Leaves the old channel's messages unread until after the close, so the offerer's reset
    /// waits for them.
    reads_late: bool,
    /// Closes "old" itself when it resumes reading, while that reset still waits.
    closes: bool,
    /// Polls events only every this many turns.
    event_every: usize,
}

/// The offerer opens "old", fills it, closes it, and reopens "new" on its close.
fn run(receiver_order: [Poll; 3], receiver: Receiver) -> Result<Vec<Seen>> {
    let start = Instant::now();
    let mut now = start;
    let order = [Poll::Event, Poll::Read, Poll::Write];
    let mut offerer = Peer::new("127.0.0.1:50020".parse()?, RTCDtlsRole::Server, order, now)?;
    let mut answerer = Peer::new(
        "127.0.0.1:50021".parse()?,
        RTCDtlsRole::Client,
        receiver_order,
        now,
    )?;
    answerer.reading = !receiver.reads_late;
    answerer.event_every = receiver.event_every;
    let old = offerer
        .pc
        .create_data_channel("old", Some(RTCDataChannelInit::default()))?
        .id();

    let offer = offerer.pc.create_offer(None)?;
    offerer.pc.set_local_description(now, offer.clone())?;
    answerer.pc.set_remote_description(now, offer)?;
    let answer = answerer.pc.create_answer(None)?;
    answerer.pc.set_local_description(now, answer.clone())?;
    offerer.pc.set_remote_description(now, answer)?;

    let mut close_at = None;
    let mut closed_at = None;
    let mut new = None;
    for turn in 0..MAX_TURNS {
        if answerer.new_messages() == NEW_MESSAGES {
            // Let the events still pending be polled too.
            answerer.event_every = 1;
            answerer.turn(now, |_, _, _| Ok(()))?;
            break;
        }
        if close_at == Some(turn) {
            offerer.pc.data_channel(old).expect("old exists").close()?;
            closed_at = Some(turn);
        }
        if receiver.reads_late && closed_at.is_some_and(|at| turn == at + READ_DELAY_TURNS) {
            if receiver.closes {
                let (id, _) = answerer
                    .labels
                    .iter()
                    .find(|(_, label)| label == "old")
                    .expect("old opened on the answerer");
                answerer.pc.data_channel(*id).expect("old exists").close()?;
            }
            answerer.reading = true;
        }

        let written = offerer.turn(now, |pc, event, now| {
            match event {
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(id))
                    if *id == old =>
                {
                    let mut channel = pc.data_channel(old).expect("old is open");
                    for i in 0..OLD_MESSAGES {
                        channel.send_text(now, format!("old-{i}"))?;
                    }
                    close_at = Some(turn + 2);
                }
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnClose(id))
                    if *id == old && new.is_none() =>
                {
                    let mut channel =
                        pc.create_data_channel("new", Some(RTCDataChannelInit::default()))?;
                    new = Some(channel.id());
                    for i in 0..NEW_MESSAGES {
                        channel.send_text(now, format!("new-{i}"))?;
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
        answerer.deliver(offerer.addr, written, now);
        let written = answerer.turn(now, |_, _, _| Ok(()))?;
        offerer.deliver(answerer.addr, written, now);

        now += Duration::from_millis(1);
        offerer.pc.handle_timeout(now)?;
        answerer.pc.handle_timeout(now)?;
    }

    offerer.pc.close(now)?;
    answerer.pc.close(now)?;
    Ok(answerer.seen())
}

const ORDERS: [[Poll; 3]; 6] = [
    [Poll::Write, Poll::Event, Poll::Read],
    [Poll::Write, Poll::Read, Poll::Event],
    [Poll::Event, Poll::Write, Poll::Read],
    [Poll::Event, Poll::Read, Poll::Write],
    [Poll::Read, Poll::Write, Poll::Event],
    [Poll::Read, Poll::Event, Poll::Write],
];

fn summary(seen: &[Seen]) -> String {
    let old = seen
        .iter()
        .filter(|seen| matches!(seen, Seen::Message(label, _) if label == "old"))
        .count();
    let rest: Vec<_> = seen
        .iter()
        .filter(|seen| !matches!(seen, Seen::Message(label, text) if label == "old" && text.starts_with("old")))
        .collect();
    format!("{old} messages on old, then {rest:?}")
}

/// The new channel opens after the old one closed, and gets its own messages.
fn assert_reopened_after_close(seen: &[Seen], order: [Poll; 3]) {
    let close = seen
        .iter()
        .position(|seen| *seen == Seen::Close("old".into()));
    let open = seen
        .iter()
        .position(|seen| *seen == Seen::Open("new".into()));
    let new_messages: Vec<_> = seen
        .iter()
        .filter_map(|seen| match seen {
            Seen::Message(label, text) if text.starts_with("new") => {
                Some((label.as_str(), text.as_str()))
            }
            _ => None,
        })
        .collect();
    let expected: Vec<_> = (0..NEW_MESSAGES)
        .map(|i| ("new", format!("new-{i}")))
        .collect();
    let ok = matches!((close, open), (Some(close), Some(open)) if close < open)
        && new_messages.len() == NEW_MESSAGES
        && new_messages.iter().zip(&expected).all(|((label, text), (l, t))| label == l && text == t)
        && seen.iter().all(|seen| !matches!(seen, Seen::Message(label, text) if label == "old" && !text.starts_with("old")));
    assert!(ok, "{order:?}: {}", summary(seen));
}

/// Every message of the old channel is delivered on it before it closes; then the new channel
/// opens and gets its own messages, whichever order the receiving application polls in.
#[test]
fn a_reopened_channel_waits_for_the_old_close_in_every_poll_order() -> Result<()> {
    for order in ORDERS {
        let seen = run(
            order,
            Receiver {
                reads_late: true,
                closes: false,
                event_every: 1,
            },
        )?;
        assert_reopened_after_close(&seen, order);
        let mut old: Vec<Seen> = vec![Seen::Open("old".into())];
        old.extend((0..OLD_MESSAGES).map(|i| Seen::Message("old".into(), format!("old-{i}"))));
        old.push(Seen::Close("old".into()));
        assert!(
            seen.len() > old.len() && seen[..old.len()] == old[..],
            "{order:?}: {}",
            summary(&seen)
        );
    }
    Ok(())
}

/// The receiving application closes the old channel itself while the peer's reset waits for
/// its unread messages. Closing drops those, completes the reset at once, and the peer reopens.
#[test]
fn a_reopened_channel_waits_for_the_old_close_after_a_local_close() -> Result<()> {
    for order in ORDERS {
        let seen = run(
            order,
            Receiver {
                reads_late: true,
                closes: true,
                event_every: 1,
            },
        )?;
        assert_reopened_after_close(&seen, order);
    }
    Ok(())
}

/// The receiving application reads at once, so the peer's reset completes as it arrives, but
/// polls events only now and then. The close still waits for its event while the peer reopens.
#[test]
fn a_reopened_channel_waits_for_the_old_close_when_events_are_polled_rarely() -> Result<()> {
    for event_every in [3, 7] {
        for order in ORDERS {
            let seen = run(
                order,
                Receiver {
                    reads_late: false,
                    closes: false,
                    event_every,
                },
            )?;
            assert_reopened_after_close(&seen, order);
        }
    }
    Ok(())
}
