//! Wave B: ICE restart and trickle ICE through each example's own page and
//! signaling, against local STUN and TURN services only.
use crate::{
    cdp::{Chrome, Page},
    flows::js,
    http::{free_port, wait_listening},
    net::MappedStun,
    process::Example,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{collections::BTreeSet, net::SocketAddr};

const CONNECTED: &str =
    "window.__pcs.length && window.__pcs.at(-1).connectionState === 'connected'";

/// The ICE username fragments of the newest peer connection's descriptions and
/// of the credentials its transport is actually using.
async fn credentials(page: &Page) -> Result<Value> {
    page.run(
        r#"
        const pc = window.__pcs.at(-1);
        const ufrag = sdp => (sdp.match(/a=ice-ufrag:(\S+)/) || [])[1];
        const t = (await __stats("transport", pc))[0] || {};
        return {local: ufrag(pc.localDescription.sdp), remote: ufrag(pc.remoteDescription.sdp),
                inUse: t.iceLocalUsernameFragment, dtls: t.dtlsState};
        "#,
    )
    .await
}

/// B01 ice-restart: the page's initial offer and two restarts of the same
/// peer connection through `/doSignaling`.
async fn ice_restart() -> Result<()> {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut ex = Example::spawn_with(
        "ice-restart",
        &["--addr", &addr],
        &["examples/ice-restart/index.html"],
    )
    .await?;
    wait_listening(port, 30).await?;
    let chrome = Chrome::launch("b01", &[]).await?;
    let page = chrome.open(&format!("http://{addr}/"), "").await?;
    page.wait(CONNECTED, "the initial connection", 20).await?;
    let messages = "document.querySelectorAll('#inboundDataChannelMessages p').length";
    page.wait(&format!("{messages} >= 1"), "a server message", 10)
        .await?;
    let channel = page.eval("dc.id").await?;
    let mut seen = vec![credentials(&page).await?];
    let mut from = 0;
    for round in 1..=2 {
        let before = page.eval(messages).await?.as_u64().unwrap_or(0);
        page.click("button[onclick*='doSignaling(true)']").await?;
        from = ex
            .wait_after(from, "Received ICE restart signaling request", 15)
            .await?
            + 1;
        let old = seen.last().unwrap().clone();
        page.wait(
            &format!(
                "window.__pcs[0].remoteDescription.sdp.includes('a=ice-ufrag:') && \
                 !window.__pcs[0].remoteDescription.sdp.includes({})",
                js(format!(
                    "a=ice-ufrag:{}",
                    old["remote"].as_str().unwrap_or("")
                ))
            ),
            "the restarted answer",
            15,
        )
        .await?;
        page.wait(CONNECTED, "the restarted connection", 20).await?;
        let now = credentials(&page).await?;
        ensure!(
            now["inUse"] == now["local"] && now["dtls"] == "connected",
            "round {round}: transport not on the new credentials: {now}"
        );
        page.wait(
            &format!("{messages} >= {}", before + 2),
            "server messages after the restart",
            12,
        )
        .await?;
        seen.push(now);
    }
    let locals: BTreeSet<_> = seen.iter().map(|c| c["local"].to_string()).collect();
    let remotes: BTreeSet<_> = seen.iter().map(|c| c["remote"].to_string()).collect();
    ensure!(
        locals.len() == 3 && remotes.len() == 3,
        "restarts reused credentials: {seen:?}"
    );
    ensure!(
        page.eval("dc.readyState").await? == "open" && page.eval("dc.id").await? == channel,
        "the original channel did not survive"
    );
    let times: Vec<String> = serde_json::from_value(
        page.eval("[...document.querySelectorAll('#inboundDataChannelMessages p')].map(p => p.textContent)")
            .await?,
    )?;
    let instants: Vec<(u64, u64)> = times.iter().filter_map(|t| instant(t)).collect();
    ensure!(
        instants.len() == times.len() && instants.windows(2).all(|w| w[0] < w[1]),
        "server time did not advance: {times:?}"
    );
    let pairs = page
        .eval("document.querySelectorAll('#iceSelectedPairs li').length")
        .await?;
    ensure!(
        pairs.as_u64().unwrap_or(0) >= 2,
        "no selected pair was reported"
    );
    page.check_clean(&[])?;
    ex.interrupt(15).await?;
    Ok(())
}

/// `Instant { tv_sec: 1, tv_nsec: 2 }` as printed by the example.
fn instant(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        text.split(name)
            .nth(1)?
            .trim_start_matches([':', ' '])
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse()
            .ok()
    };
    Some((field("tv_sec")?, field("tv_nsec")?))
}

example_test!(b01_ice_restart, 90, ice_restart());

/// Wraps the page's WebSocket to record traffic, rewrite Chrome's host
/// candidates to a chosen address and drop chosen remote candidate types.
const TRICKLE_INIT: &str = r#"
(() => {
    const WS = window.WebSocket;
    window.__ws = {sent: [], recv: [], dropped: []};
    const rewrite = c => {
        const r = window.__rewrite;
        if (!r || !c.candidate) return c;
        const t = c.candidate.split(" ");
        // Chrome signals .local names or interface addresses for its hosts.
        if (t.length > 7 && t[7] === "host") {
            if (r.addr) t[4] = r.addr;
            if (r.port) t[5] = String(r.port);
        }
        return {...c, candidate: t.join(" ")};
    };
    window.WebSocket = function (url, protocols) {
        const s = new WS(url, protocols);
        const send = s.send.bind(s);
        s.send = d => {
            let m = d;
            try { const v = JSON.parse(d); if (v.candidate) m = JSON.stringify(rewrite(v)); } catch {}
            __ws.sent.push(m);
            send(m);
        };
        const handler = Object.getOwnPropertyDescriptor(WS.prototype, "onmessage");
        Object.defineProperty(s, "onmessage", {
            get() { return handler.get.call(s); },
            set(f) {
                handler.set.call(s, e => {
                    __ws.recv.push(e.data);
                    try {
                        const v = JSON.parse(e.data);
                        if (v.candidate && (window.__dropTypes || []).some(t => (" " + v.candidate + " ").includes(" typ " + t + " "))) {
                            __ws.dropped.push(e.data);
                            return;
                        }
                    } catch {}
                    f(e);
                });
            },
        });
        window.__socket = s;
        return s;
    };
    window.WebSocket.prototype = WS.prototype;
    for (const k of ["CONNECTING", "OPEN", "CLOSING", "CLOSED"]) window.WebSocket[k] = WS[k];
})();
"#;

/// How the harness treats candidates on the page's signaling socket.
#[derive(Default)]
struct Wire {
    /// Address replacing Chrome's host candidate addresses (None keeps it),
    /// and an optional port.
    rewrite: Option<(Option<String>, Option<u16>)>,
    /// Remote candidate types withheld from Chrome.
    drop: Vec<&'static str>,
}

struct Trickle {
    _chrome: Chrome,
    page: Page,
    ex: Example,
}

/// Start a trickle example on free ports, open its page and press Start.
async fn trickle(case: &str, example: &str, args: &[String], wire: Wire) -> Result<Trickle> {
    let (http, ws) = (free_port(), free_port());
    let mut all: Vec<String> = vec![
        "--http-addr".into(),
        format!("127.0.0.1:{http}"),
        "--ws-addr".into(),
        format!("127.0.0.1:{ws}"),
    ];
    all.extend(args.iter().cloned());
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let page_file = format!("examples/{example}/index.html");
    let ex = Example::spawn_with(example, &all, &[&page_file]).await?;
    wait_listening(http, 30).await?;
    wait_listening(ws, 10).await?;
    // Signal interface addresses rather than .local names, so the examples
    // can create TURN permissions for the addresses Chrome really sends from.
    let chrome = Chrome::launch(case, &["--disable-features=WebRtcHideLocalIpsWithMdns"]).await?;
    let rewrite = match &wire.rewrite {
        Some((addr, port)) => format!("{{addr: {}, port: {}}}", js(addr), js(port)),
        None => "null".into(),
    };
    let init = format!(
        "window.__rewrite = {rewrite}; window.__dropTypes = {};\n{TRICKLE_INIT}",
        js(&wire.drop)
    );
    let page = chrome
        .open(&format!("http://127.0.0.1:{http}/?wsPort={ws}"), &init)
        .await?;
    page.wait(
        "window.__socket && __socket.readyState === 1",
        "the signaling socket",
        10,
    )
    .await?;
    page.click("#startBtn").await?;
    Ok(Trickle {
        _chrome: chrome,
        page,
        ex,
    })
}

impl Trickle {
    /// Wait for the connection, a server message and a browser reply.
    async fn exchange(&self, tag: &str, seconds: u64) -> Result<()> {
        if let Err(e) = self.page.wait(CONNECTED, "the connection", seconds).await {
            let out: Vec<_> = self
                .ex
                .lines()
                .into_iter()
                .filter(|l| !l.text.starts_with("a=") && !l.text.is_empty())
                .map(|l| l.text)
                .collect();
            let sent = self.page.eval("__ws.sent").await.unwrap_or_default();
            return Err(e.context(format!(
                "page sent {sent}; example output:\n{}",
                out.join("\n")
            )));
        }
        let msgs = "document.querySelectorAll('#inboundDataChannelMessages p.data-msg').length";
        let before = self.page.eval(msgs).await?.as_u64().unwrap_or(0);
        self.page
            .wait(&format!("{msgs} > {before}"), "a server message", 10)
            .await?;
        self.page
            .wait("dc && dc.readyState === 'open'", "the page's channel", 5)
            .await?;
        self.page.eval(&format!("dc.send({})", js(tag))).await?;
        self.ex
            .wait_line(&format!("Message from DataChannel: '{tag}'"), 10)
            .await?;
        Ok(())
    }

    /// Candidate types the example signaled, in arrival order.
    async fn signaled(&self) -> Result<Vec<String>> {
        let recv: Vec<String> = serde_json::from_value(self.page.eval("__ws.recv").await?)?;
        Ok(recv
            .iter()
            .filter_map(|m| serde_json::from_str::<Value>(m).ok())
            .filter_map(|v| v["candidate"].as_str().map(str::to_owned))
            .filter_map(|c| {
                c.split(" typ ")
                    .nth(1)?
                    .split(' ')
                    .next()
                    .map(str::to_owned)
            })
            .collect())
    }

    /// The first message the example sent must be the answer.
    async fn answer_first(&self) -> Result<()> {
        let first: Value = serde_json::from_str(
            self.page
                .eval("__ws.recv[0]")
                .await?
                .as_str()
                .context("nothing was signaled")?,
        )?;
        ensure!(first["type"] == "answer", "first signaled message {first}");
        Ok(())
    }

    async fn pair(&self) -> Result<Value> {
        self.page.eval("__pair(window.__pcs.at(-1))").await
    }

    async fn finish(mut self) -> Result<()> {
        self.page.eval("__socket.close()").await?;
        self.page.check_clean(&[])?;
        self.ex.interrupt(15).await?;
        let errors: Vec<_> = self
            .ex
            .lines()
            .into_iter()
            .filter(|l| l.err && l.text.to_lowercase().contains("error"))
            .map(|l| l.text)
            .collect();
        ensure!(errors.is_empty(), "errors: {errors:?}");
        Ok(())
    }
}

/// B02 trickle-ice-host: SDP and the host candidate travel separately; the
/// host pair carries data; a second offer on the socket replaces the session.
async fn trickle_host() -> Result<()> {
    let t = trickle("b02", "trickle-ice-host", &[], Wire::default()).await?;
    t.exchange("b02-first", 20).await?;
    t.answer_first().await?;
    // Chrome folds trickled candidates into remoteDescription; read the wire.
    let answer: Value = serde_json::from_str(&t.page.eval_str("__ws.recv[0]").await?)?;
    ensure!(
        !answer["sdp"].as_str().unwrap_or("").contains("a=candidate"),
        "the answer carried candidates"
    );
    ensure!(
        t.signaled().await? == ["host"],
        "signaled {:?}",
        t.signaled().await?
    );
    let pair = t.pair().await?;
    ensure!(
        pair["remote"] == "host" && pair["remoteAddress"] == "127.0.0.1",
        "pair {pair}"
    );
    t.ex.wait_line("Adding remote ICE candidate: candidate:", 5)
        .await
        .context("Chrome's trickled candidates never reached the example")?;
    // A candidate before any offer is ignored, not fatal.
    t.page.click("#stopBtn").await?;
    t.page
        .wait(
            "window.__pcs[0].signalingState === 'closed'",
            "the closed session",
            5,
        )
        .await?;
    t.page
        .eval(r#"__socket.send(JSON.stringify({candidate: "candidate:1 1 udp 1 127.0.0.1 9 typ host", sdpMid: "0", sdpMLineIndex: 0}))"#)
        .await?;
    t.page.click("#startBtn").await?;
    t.ex.wait_line("Received a new offer, replacing the peer connection", 10)
        .await?;
    t.exchange("b02-second", 20).await?;
    ensure!(
        t.ex.count("Peer Connection connected!") == 2,
        "two sessions"
    );
    t.finish().await
}

example_test!(b02_trickle_ice_host, 90, trickle_host());

/// B03 trickle-ice-srflx: a controlled STUN service maps the example behind a
/// real NAT. Only the mapped candidate is signaled, Chrome selects it, and
/// the data crosses the NAT in both directions.
async fn trickle_srflx() -> Result<()> {
    let nat = MappedStun::start().await?;
    let t = trickle(
        "b03",
        "trickle-ice-srflx",
        &["--stun-server".into(), nat.stun.to_string()],
        Wire {
            rewrite: Some((Some("127.0.0.1".into()), Some(nat.inside.port()))),
            ..Default::default()
        },
    )
    .await?;
    t.exchange("b03", 20).await?;
    ensure!(
        t.signaled().await? == ["srflx"],
        "signaled {:?}",
        t.signaled().await?
    );
    let pair = t.pair().await?;
    ensure!(
        pair["remote"] == "srflx" && pair["remotePort"] == nat.public.port(),
        "pair {pair} does not use the mapped address {}",
        nat.public
    );
    let (to_host, from_host) = nat.bytes();
    ensure!(
        nat.requests.load(std::sync::atomic::Ordering::Relaxed) >= 1
            && to_host > 1000
            && from_host > 1000,
        "the NAT carried {to_host} bytes in and {from_host} out"
    );
    t.finish().await
}

example_test!(b03_trickle_ice_srflx, 60, trickle_srflx());

/// A free UDP port on loopback.
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .map(|a| a.port())
        .expect("a free UDP port")
}

/// A local TURN server, from rtc-turn's own example, with a single relay
/// port. The relay socket binds the wildcard address, so its datagrams reach
/// Chrome from the interface address rather than the advertised loopback one,
/// and Chrome may label the relayed route peer reflexive; the dedicated port
/// still identifies it.
async fn turn_server(user: &str) -> Result<(Example, SocketAddr)> {
    let relay = free_udp_port().to_string();
    let ex = Example::spawn(
        "rtc-turn/turn_server_udp",
        &[
            "--listen",
            "127.0.0.1:0",
            "--user",
            user,
            "--allow-private-peers",
            "--relay-min",
            &relay,
            "--relay-max",
            &relay,
        ],
    )
    .await?;
    let (_, addr) = ex
        .wait_from(0, "the TURN listener", 30, |l| {
            l.text
                .strip_prefix("UDP TURN listening on ")?
                .split(';')
                .next()?
                .parse::<SocketAddr>()
                .ok()
        })
        .await?;
    Ok((ex, addr))
}

fn turn_args(turn: SocketAddr, user: &str) -> Vec<String> {
    vec![
        "--turn-host".into(),
        turn.ip().to_string(),
        "--turn-port".into(),
        turn.port().to_string(),
        "--turn-user".into(),
        user.into(),
    ]
}

/// B04 trickle-ice-relay: only the relay candidate is signaled, permission is
/// granted for Chrome's address, and the selected route is the relay.
async fn trickle_relay() -> Result<()> {
    let (_turn, addr) = turn_server("user=pass").await?;
    let t = trickle(
        "b04",
        "trickle-ice-relay",
        &turn_args(addr, "user=pass"),
        Wire::default(),
    )
    .await?;
    t.exchange("b04", 25).await?;
    let relay =
        t.ex.wait_from(0, "the allocation", 1, |l| {
            l.text
                .strip_prefix("TURN allocation successful, relay address: ")?
                .parse::<SocketAddr>()
                .ok()
        })
        .await?
        .1;
    t.ex.wait_line("CreatePermission for peer addr ", 1).await?;
    ensure!(
        t.signaled().await? == ["relay"],
        "signaled {:?}",
        t.signaled().await?
    );
    let pair = t.pair().await?;
    ensure!(
        (pair["remote"] == "relay" || pair["remote"] == "prflx")
            && pair["remotePort"] == relay.port(),
        "pair {pair} is not the relay {relay}"
    );
    t.finish().await
}

example_test!(b04_trickle_ice_relay, 60, trickle_relay());

/// B04 with credentials the server rejects: no relay candidate, no session.
async fn trickle_relay_bad_credentials() -> Result<()> {
    let (_turn, addr) = turn_server("user=pass").await?;
    let mut args = turn_args(addr, "user=wrong");
    args.push("--debug".into());
    let t = trickle("b04x", "trickle-ice-relay", &args, Wire::default()).await?;
    t.ex.wait_line("TURN allocation error", 20).await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    ensure!(t.signaled().await?.is_empty(), "a candidate was signaled");
    ensure!(
        t.page.eval(CONNECTED).await? != true,
        "connected without a relay"
    );
    Ok(())
}

example_test!(
    b04_trickle_ice_relay_bad_credentials,
    60,
    trickle_relay_bad_credentials()
);

/// B05 trickle-ice with a set of candidate flags. `S` uses the NAT-backed
/// STUN service so a mapped route is real; `drop` withholds candidate types
/// from Chrome to force the remaining route.
async fn trickle_flags(case: &str, flags: &str, drop: Vec<&'static str>) -> Result<()> {
    let nat = MappedStun::start().await?;
    let (_turn, turn) = turn_server("user=pass").await?;
    let mut args = vec!["--stun-server".into(), nat.stun.to_string()];
    args.extend(turn_args(turn, "user=pass"));
    for (flag, name) in [('H', "host"), ('S', "srflx"), ('R', "relay")] {
        if flags.contains(flag) {
            args.push(format!("--enable-{name}"));
        }
    }
    // The NAT's inside address stands in for Chrome only when the mapped route
    // is the one under test; otherwise Chrome is reached directly.
    let via_nat =
        flags == "S" || drop.contains(&"host") && flags.contains('S') && !flags.contains('R');
    // Behind the NAT the example reaches Chrome only through its inside
    // address. With hosts withheld and a relay, Chrome's candidates keep their
    // address (TURN permissions are per address) but name a dead port, so
    // only the relay can carry the session.
    let relay_only = drop.contains(&"host") && flags.contains('R');
    let rewrite = if via_nat {
        Some((Some("127.0.0.1".into()), Some(nat.inside.port())))
    } else if relay_only {
        Some((None, Some(free_udp_port())))
    } else {
        None
    };
    let t = trickle(
        case,
        "trickle-ice",
        &args,
        Wire {
            rewrite,
            drop: drop.clone(),
        },
    )
    .await?;
    t.exchange(case, 30).await?;
    let want: BTreeSet<&str> = if flags.is_empty() {
        ["host"].into()
    } else {
        [('H', "host"), ('S', "srflx"), ('R', "relay")]
            .into_iter()
            .filter(|(f, _)| flags.contains(*f))
            .map(|(_, n)| n)
            .collect()
    };
    let got = t.signaled().await?;
    let got_set: BTreeSet<&str> = got.iter().map(String::as_str).collect();
    ensure!(
        got_set == want,
        "{flags}: signaled {got:?}, expected {want:?}"
    );
    if flags.is_empty() {
        t.ex.wait_line("fallback to use Host type", 1).await?;
    }
    let pair = t.pair().await?;
    let relay_port =
        t.ex.wait_from(0, "the allocation", 1, |l| {
            l.text
                .strip_prefix("TURN allocation successful, relay address: ")?
                .parse::<SocketAddr>()
                .ok()
        })
        .await
        .ok()
        .map(|(_, a)| a.port());
    let base_port =
        t.ex.wait_from(0, "the socket", 1, |l| {
            l.text
                .strip_prefix("UDP socket bound to: ")?
                .parse::<SocketAddr>()
                .ok()
        })
        .await?
        .1
        .port();
    // Peer reflexive routes are named by port: the relay's, or the socket
    // that is the base of the host and server reflexive candidates. A route to
    // the base is direct and never counts as a mapped-path pass.
    let remote = match pair["remote"].as_str().unwrap_or("") {
        "prflx" if relay_port.is_some() && pair["remotePort"] == relay_port.unwrap() => "relay",
        "prflx" if pair["remotePort"] == base_port => "base",
        other => other,
    };
    let mut usable: Vec<&str> = want.iter().copied().filter(|w| !drop.contains(w)).collect();
    if !via_nat && !relay_only && (flags.contains('S') || flags.contains('H') || flags.is_empty()) {
        usable.push("base");
    }
    if relay_only {
        // rtc-ice pairs a peer reflexive remote candidate with every local
        // candidate, against RFC 8445 section 7.3.1.3, so a relayed request
        // also opens the direct pair from the base and nomination picks it.
        // What the example controls is that its relay path works in the mixed
        // case: its checks must reach Chrome through the relay port.
        let port = relay_port.context("no relay allocation")?;
        let check = format!(
            r#"(async () => {{
                const report = await window.__pcs.at(-1).getStats();
                return [...report.values()].some(p => p.type === "candidate-pair" &&
                    p.requestsReceived > 0 && report.get(p.remoteCandidateId).port === {port});
            }})()"#
        );
        let relayed = match t.page.wait(&check, "a check through the relay", 10).await {
            Ok(()) => Value::Bool(true),
            Err(_) => Value::Bool(false),
        };
        if relayed != true {
            let pairs = t
                .page
                .run(
                    r#"
                    const report = await window.__pcs.at(-1).getStats();
                    return [...report.values()].filter(p => p.type === "candidate-pair").map(p => {
                        const r = report.get(p.remoteCandidateId), l = report.get(p.localCandidateId);
                        return `${l.candidateType}:${l.port} -> ${r.candidateType}:${r.port} ${p.state} req=${p.requestsSent} res=${p.responsesReceived} rreq=${p.requestsReceived}`;
                    });
                    "#,
                )
                .await?;
            let out: Vec<_> =
                t.ex.lines()
                    .into_iter()
                    .map(|l| l.text)
                    .filter(|l| !l.starts_with("a="))
                    .collect();
            anyhow::bail!(
                "{flags}: no check arrived through relay port {port}: {pairs}\n{}",
                out.join("\n")
            );
        }
    } else {
        ensure!(
            usable.contains(&remote),
            "{flags}: selected {pair}, usable {usable:?}"
        );
    }
    if remote == "srflx" {
        ensure!(pair["remotePort"] == nat.public.port(), "{flags}: {pair}");
        let (a, b) = nat.bytes();
        ensure!(
            a > 1000 && b > 1000,
            "{flags}: the NAT carried {a}/{b} bytes"
        );
    }
    if remote == "relay" {
        ensure!(
            relay_port.is_some() && pair["remotePort"] == relay_port.unwrap(),
            "{flags}: {pair} is not on the relay port"
        );
    }
    eprintln!("{flags}: signaled {got:?}, selected {remote}");
    t.finish().await
}

example_test!(
    b05_trickle_ice_default,
    60,
    trickle_flags("b05", "", vec![])
);
example_test!(b05_trickle_ice_h, 60, trickle_flags("b05h", "H", vec![]));
example_test!(b05_trickle_ice_s, 60, trickle_flags("b05s", "S", vec![]));
example_test!(b05_trickle_ice_r, 60, trickle_flags("b05r", "R", vec![]));
example_test!(b05_trickle_ice_hs, 60, trickle_flags("b05hs", "HS", vec![]));
example_test!(b05_trickle_ice_hr, 60, trickle_flags("b05hr", "HR", vec![]));
example_test!(b05_trickle_ice_sr, 60, trickle_flags("b05sr", "SR", vec![]));
example_test!(
    b05_trickle_ice_hsr,
    60,
    trickle_flags("b05hsr", "HSR", vec![])
);
example_test!(
    b05_trickle_ice_hr_relay_only,
    60,
    trickle_flags("b05hr2", "HR", vec!["host"])
);
example_test!(
    b05_trickle_ice_hs_mapped_only,
    60,
    trickle_flags("b05hs2", "HS", vec!["host"])
);
