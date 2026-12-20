//! Data channel examples and application signaling.
use crate::{
    cdp::{Chrome, Page},
    flows::{Input, answer_setup, fiddle_offer, js, start_with_offer},
    http::{Capture, free_port, get, loopback, post, wait_listening},
    process::{Example, encode_sdp, setup},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::time::Duration;

/// A01 data-channels: the demo offers and creates channel "foo". The example
/// echoes every message; the demo logs the echoes in order.
async fn data_channels(case: &str, args: &[&str], input: Input) -> Result<()> {
    let s = fiddle_offer(case, "data-channels", args, input, "").await?;
    s.connected(args).await?;
    s.ex.wait_line("Data channel 'foo'-'", 20).await?;
    let mut from = 0;
    for i in 1..=3 {
        let msg = format!("{case}-{i}");
        s.page.set_value("#message", &msg).await?;
        s.page.click("[onclick*='sendMessage']").await?;
        from =
            s.ex.wait_after(
                from,
                &format!("Message from DataChannel 'foo': '{msg}', Echoing back"),
                15,
            )
            .await?;
        s.page
            .wait(
                &format!(
                    "document.getElementById('logs').innerText.includes({})",
                    js(format!("payload '{msg}'"))
                ),
                "the echoed message",
                15,
            )
            .await?;
    }
    let logs = s
        .page
        .eval_str("document.getElementById('logs').innerText")
        .await?;
    let echoed: Vec<_> = logs
        .lines()
        .filter_map(|l| l.split("payload '").nth(1))
        .collect();
    let expected: Vec<_> = (1..=3).map(|i| format!("{case}-{i}'")).collect();
    ensure!(echoed == expected, "echo order {echoed:?}");
    s.finish(&[]).await
}

example_test!(
    a01_data_channels,
    60,
    data_channels("a01", &[], Input::Stdin)
);
example_test!(
    a01_data_channels_client,
    60,
    data_channels("a01c", &["--client"], Input::Stdin)
);
example_test!(
    a01_data_channels_file,
    60,
    data_channels("a01f", &[], Input::File)
);

/// Chrome answers an offer held in `offer`, optionally forcing its DTLS role,
/// and records channels and messages in `window.t`.
async fn chrome_answer(page: &Page, offer: &Value, setup_override: Option<&str>) -> Result<Value> {
    page.run(&format!(
        r#"
        const offer = {offer};
        window.t = {{channels: [], messages: [], closes: 0, candidates: []}};
        const pc = new RTCPeerConnection();
        pc.onicecandidate = e => e.candidate && t.candidates.push(e.candidate.toJSON());
        pc.ondatachannel = ({{channel}}) => {{
            t.channels.push({{label: channel.label, id: channel.id, ordered: channel.ordered,
                             maxRetransmits: channel.maxRetransmits}});
            t.dc = channel;
            channel.onmessage = e => t.messages.push([typeof e.data, e.data]);
            channel.onclose = () => t.closes++;
        }};
        await pc.setRemoteDescription(offer);
        const answer = await pc.createAnswer();
        const role = {role};
        if (role) answer.sdp = answer.sdp.replace(/a=setup:\w+/g, "a=setup:" + role);
        await pc.setLocalDescription(answer);
        const desc = await gathered(pc);
        return {{type: desc.type, sdp: desc.sdp}};
        "#,
        offer = offer,
        role = js(setup_override)
    ))
    .await
}

/// Chrome's DTLS role from transport stats.
async fn dtls_role(page: &Page) -> Result<String> {
    page.wait(
        "window.__pcs[0].connectionState === 'connected'",
        "Chrome connection",
        30,
    )
    .await?;
    page.eval_str("window.__stats('transport').then(t => t[0].dtlsRole)")
        .await
}

/// A02 data-channels-create: the example offers its own channel "data".
/// Chrome sees exactly one channel, checks the first message and replies.
async fn data_channels_create(case: &str, args: &[&str], chrome_setup: Option<&str>) -> Result<()> {
    let chrome = Chrome::launch(case, &[]).await?;
    let page = chrome.open_local(case, "").await?;
    let mut ex = Example::spawn("data-channels-create", args).await?;
    let offer = ex.wait_sdp("offer", 20).await?;
    ensure!(setup(offer["sdp"].as_str().unwrap()) == "actpass");
    let answer = chrome_answer(&page, &offer, chrome_setup).await?;
    ex.write_line(&encode_sdp(&answer)).await?;
    let role = dtls_role(&page).await?;
    // An offerer's --client preference does not choose its role; Chrome's
    // answer does.
    let expected = if chrome_setup == Some("passive") {
        "server"
    } else {
        "client"
    };
    ensure!(
        role == expected,
        "Chrome DTLS role {role}, expected {expected}"
    );
    // The handle in the open line is local; the SCTP stream is what Chrome sees.
    let open = ex
        .wait_from(0, "the open channel", 20, |l| {
            l.text
                .split("open on SCTP stream Some(")
                .nth(1)
                .and_then(|r| r.strip_suffix(')'))
                .and_then(|id| id.parse::<u16>().ok())
        })
        .await?
        .1;
    // RFC 8832 section 6: the DTLS client uses even streams, the server odd.
    let example_is_client = role == "server";
    ensure!(
        (open % 2 == 0) == example_is_client,
        "stream {open} has the wrong parity for a DTLS {} example",
        if example_is_client {
            "client"
        } else {
            "server"
        }
    );
    let (_, sent) = ex
        .wait_from(0, "a sent message", 20, |l| {
            l.text
                .strip_prefix("Sending '")
                .map(|r| r.trim_end_matches('\'').to_owned())
        })
        .await?;
    page.wait(
        &format!("t.messages.some(m => m[1] === {})", js(&sent)),
        "the example's first message",
        10,
    )
    .await?;
    let t = page.eval("t").await?;
    ensure!(
        t["channels"].as_array().map(Vec::len) == Some(1),
        "channels {t}"
    );
    ensure!(
        t["channels"][0]["label"] == "data" && t["channels"][0]["id"] == json!(open),
        "example opened stream {open}, Chrome saw {}",
        t["channels"][0]
    );
    ensure!(
        t["messages"][0] == json!(["string", sent]),
        "first message {t}"
    );
    let reply = format!("{case}-reply");
    page.eval(&format!("t.dc.send({})", js(&reply))).await?;
    ex.wait_line(&format!("Message from DataChannel 'data': '{reply}'"), 10)
        .await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    ensure!(
        page.eval("t.channels.length").await? == json!(1),
        "duplicate channel"
    );
    page.check_clean(&[])?;
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(
    a02_data_channels_create,
    60,
    data_channels_create("a02", &[], None)
);
example_test!(
    a02_data_channels_create_client,
    60,
    data_channels_create("a02c", &["--client"], None)
);
example_test!(
    a02_data_channels_create_passive_browser,
    60,
    data_channels_create("a02p", &[], Some("passive"))
);

/// A03 data-channels-close: Chrome opens "foo"; the example sends random
/// strings every five seconds and closes after `--close-after` sends. With
/// `browser_close`, Chrome closes after the first message instead.
async fn data_channels_close(
    case: &str,
    args: &[&str],
    sends: usize,
    browser_close: bool,
) -> Result<()> {
    let chrome = Chrome::launch(case, &[]).await?;
    let page = chrome.open_local(case, "").await?;
    let offer = page
        .run(
            r#"
            window.t = {messages: [], closes: 0, opens: 0};
            const pc = new RTCPeerConnection();
            t.dc = pc.createDataChannel("foo");
            t.dc.onopen = () => t.opens++;
            t.dc.onclose = () => t.closes++;
            t.dc.onmessage = e => t.messages.push(e.data);
            await pc.setLocalDescription(await pc.createOffer());
            const desc = await gathered(pc);
            window.pc = pc;
            return encodeSdp(desc);
            "#,
        )
        .await?;
    let ex = start_with_offer(
        "data-channels-close",
        args,
        Input::Stdin,
        offer.as_str().unwrap(),
    )
    .await?;
    let answer = ex.wait_sdp("answer", 20).await?;
    ensure!(setup(answer["sdp"].as_str().unwrap()) == answer_setup("data-channels-close", args));
    page.eval(&format!("pc.setRemoteDescription({answer})"))
        .await?;
    page.wait("t.opens === 1", "channel open", 30).await?;
    ex.wait_line("Random messages will now be sent every 5 seconds", 10)
        .await?;
    let sent_text = |ex: &Example| -> Vec<String> {
        ex.stdout()
            .iter()
            .filter_map(|l| l.strip_prefix("Sending '"))
            .map(|r| r.trim_end_matches('\'').to_owned())
            .collect()
    };
    if browser_close {
        ex.wait_line("Sending '", 15).await?;
        page.wait("t.messages.length === 1", "first message", 10)
            .await?;
        page.eval("t.dc.close()").await?;
    } else {
        ex.wait_line(
            "Sent times out. Closing data channel 'foo'",
            15 + 6 * sends as u64,
        )
        .await?;
    }
    page.wait("t.closes === 1", "Chrome close event", 15)
        .await?;
    ex.wait_line("closed.", 15).await?;
    let sent = sent_text(&ex);
    // A countdown stopped by close sends nothing more.
    tokio::time::sleep(Duration::from_secs(7)).await;
    ensure!(sent_text(&ex) == sent, "example kept sending after close");
    let messages: Vec<String> = serde_json::from_value(page.eval("t.messages").await?)?;
    ensure!(
        messages == sent,
        "Chrome received {messages:?}, example sent {sent:?}"
    );
    ensure!(
        sent.len() == sends,
        "sent {} messages, expected {sends}",
        sent.len()
    );
    ensure!(page.eval("t.closes").await? == json!(1));
    page.check_clean(&[])?;
    Ok(())
}

example_test!(
    a03_data_channels_close_default,
    75,
    data_channels_close("a03", &[], 5, false)
);
example_test!(
    a03_data_channels_close_after_one,
    45,
    data_channels_close("a03o", &["--close-after", "1", "--client"], 1, false)
);
example_test!(
    a03_data_channels_close_by_browser,
    45,
    data_channels_close("a03b", &[], 1, true)
);

/// Count lines containing `needle`.
fn count(ex: &Example, needle: &str) -> usize {
    ex.count(needle)
}

fn throughputs(ex: &Example) -> Vec<f64> {
    ex.stdout()
        .iter()
        .filter_map(|l| l.strip_prefix("Throughput is about "))
        .filter_map(|r| r.split(' ').next()?.parse().ok())
        .collect()
}

/// A04 data-channels-flow-control: the shipped in-process pair.
async fn flow_control_pair() -> Result<()> {
    let mut ex = Example::spawn("data-channels-flow-control", &[]).await?;
    ex.wait_line("Requester: Data channel opened", 20).await?;
    ex.wait_line("Responder: Data channel opened", 20).await?;
    ex.wait_from(0, "four throughput reports", 20, |_| {
        (throughputs(&ex).len() >= 4).then_some(())
    })
    .await?;
    // Over loopback the pair drains fast enough that the buffer may only pass
    // the low-water mark; the pause itself is checked against Chrome below.
    ensure!(
        count(&ex, "OnBufferedAmountLow") >= 2,
        "no repeated drain below the low-water mark"
    );
    ensure!(
        throughputs(&ex).iter().all(|v| *v > 0.0),
        "{:?}",
        throughputs(&ex)
    );
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(a04_flow_control_pair, 60, flow_control_pair());

/// A04 with Chrome as the receiving responder: the example's requester sends
/// unordered, zero-retransmit 1 KiB messages under its buffer thresholds.
async fn flow_control_browser_responder() -> Result<()> {
    let chrome = Chrome::launch("a04r", &[]).await?;
    let page = chrome.open_local("a04r", "").await?;
    let mut ex = Example::spawn("data-channels-flow-control", &["--role", "requester"]).await?;
    let offer = ex.wait_sdp("offer", 20).await?;
    page.eval("window.bytes = 0; window.chunks = 0; window.sizes = {}")
        .await?;
    let answer = chrome_answer(&page, &offer, None).await?;
    ex.write_line(&encode_sdp(&answer)).await?;
    page.wait("t.channels.length === 1", "the requester's channel", 30)
        .await?;
    page.eval("t.dc.onmessage = e => { const n = e.data.byteLength ?? e.data.length ?? e.data.size; window.bytes += n; window.chunks++; window.sizes[n] = (window.sizes[n] || 0) + 1; }; 0")
        .await?;
    let ch = page.eval("t.channels[0]").await?;
    ensure!(
        ch["label"] == "data" && ch["ordered"] == json!(false) && ch["maxRetransmits"] == json!(0),
        "channel parameters {ch}"
    );
    page.wait(
        "window.bytes > 4 * 1024 * 1024",
        "4 MiB delivered to Chrome",
        30,
    )
    .await?;
    // Stall Chrome so nothing is acknowledged: the requester must stop at the
    // high-water mark rather than queue without bound, then drain afterwards.
    let before = ex.lines().len();
    chrome.freeze(true)?;
    let paused = ex
        .wait_after(before, "Requester: OnBufferedAmountHigh", 10)
        .await;
    chrome.freeze(false)?;
    let high = paused.context("the requester never paused at the high-water mark")?;
    ex.wait_after(high, "Requester: OnBufferedAmountLow", 15)
        .await
        .context("the requester never resumed below the low-water mark")?;
    // One snapshot: messages keep arriving between separate evaluations.
    let snap = page
        .eval("({bytes: window.bytes, chunks: window.chunks, sizes: window.sizes})")
        .await?;
    let (bytes, chunks) = (
        snap["bytes"].as_u64().unwrap_or(0),
        snap["chunks"].as_u64().unwrap_or(0),
    );
    ensure!(
        bytes == chunks * 1024 && snap["sizes"].as_object().map(|m| m.len()) == Some(1),
        "message boundaries lost: {snap}"
    );
    eprintln!("delivered {chunks} messages of 1 KiB to Chrome");
    page.check_clean(&[])?;
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(
    a04_flow_control_browser_responder,
    75,
    flow_control_browser_responder()
);

/// A04 with Chrome as the sending requester, applying the same thresholds.
async fn flow_control_browser_requester() -> Result<()> {
    let chrome = Chrome::launch("a04q", &[]).await?;
    let page = chrome.open_local("a04q", "").await?;
    let offer = page
        .run(
            r#"
            window.t = {high: 0, low: 0, sent: 0, open: false};
            const pc = window.pc = new RTCPeerConnection();
            const dc = t.dc = pc.createDataChannel("data", {ordered: false, maxRetransmits: 0});
            dc.bufferedAmountLowThreshold = 512 * 1024;
            const chunk = new Uint8Array(1024);
            let paused = false;
            const pump = () => {
                while (dc.readyState === "open" && dc.bufferedAmount < 1024 * 1024) {
                    dc.send(chunk);
                    t.sent++;
                }
                if (dc.readyState === "open" && !paused) { paused = true; t.high++; }
            };
            dc.onbufferedamountlow = () => { if (paused) { paused = false; t.low++; pump(); } };
            dc.onopen = () => { t.open = true; pump(); };
            await pc.setLocalDescription(await pc.createOffer());
            return encodeSdp(await gathered(pc));
            "#,
        )
        .await?;
    let ex = start_with_offer(
        "data-channels-flow-control",
        &["--role", "responder"],
        Input::Stdin,
        offer.as_str().unwrap(),
    )
    .await?;
    let answer = ex.wait_sdp("answer", 20).await?;
    page.eval(&format!("pc.setRemoteDescription({answer})"))
        .await?;
    page.wait("t.open", "channel open", 30).await?;
    ex.wait_line("Responder: Data channel opened", 20).await?;
    page.wait(
        "t.high >= 3 && t.low >= 3",
        "three pause and resume cycles",
        30,
    )
    .await?;
    ex.wait_from(0, "three throughput reports", 20, |_| {
        (throughputs(&ex).len() >= 3).then_some(())
    })
    .await?;
    let rates = throughputs(&ex);
    ensure!(
        rates.iter().skip(1).all(|v| *v > 0.0),
        "throughput {rates:?}"
    );
    page.check_clean(&[])?;
    let mut ex = ex;
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(
    a04_flow_control_browser_requester,
    75,
    flow_control_browser_requester()
);

/// A05 data-channels-offer with Chrome as the answering side. The harness is
/// the answer service: it receives the offer and trickled candidates and
/// returns Chrome's answer and candidates to the example's routes.
async fn data_channels_offer(malformed_first: bool) -> Result<()> {
    let case = if malformed_first { "a05m" } else { "a05" };
    let chrome = Chrome::launch(case, &[]).await?;
    let page = chrome.open_local(case, "").await?;
    let mut answer_service = Capture::bind().await?;
    let offer_port = free_port();
    let offer_addr = format!("127.0.0.1:{offer_port}");
    let mut ex = Example::spawn(
        "data-channels-offer",
        &[
            "--offer-address",
            &offer_addr,
            "--answer-address",
            &answer_service.addr().to_string(),
        ],
    )
    .await?;
    let offer: Value = serde_json::from_str(&answer_service.next("/sdp", 20).await?)?;
    ensure!(offer["type"] == "offer");
    ensure!(
        !offer["sdp"].as_str().unwrap().contains("a=candidate"),
        "offer already carries candidates"
    );
    let trickled = answer_service.next("/candidate", 10).await?;
    ensure!(
        trickled.starts_with("candidate:"),
        "candidate body {trickled}"
    );
    let answer = chrome_answer(&page, &offer, None).await?;
    if malformed_first {
        let (status, _) = post(&format!("http://{offer_addr}/sdp"), "{not json").await?;
        ensure!(status == 400, "malformed answer returned {status}");
        ex.wait_line("Failed to deserialize SDP", 5).await?;
    }
    let (status, _) = post(&format!("http://{offer_addr}/sdp"), &answer.to_string()).await?;
    ensure!(status == 200, "answer returned {status}");
    ex.wait_line("Remote description set successfully", 10)
        .await?;
    page.eval(&format!(
        "window.__pcs[0].addIceCandidate({{candidate: {}, sdpMid: '0'}})",
        js(&trickled)
    ))
    .await?;
    let ours = page
        .eval("t.candidates.filter(c => / udp /.test(c.candidate) && / host /.test(c.candidate))")
        .await?;
    for c in ours.as_array().context("candidates")? {
        let (status, _) = post(
            &format!("http://{offer_addr}/candidate"),
            &loopback(c["candidate"].as_str().unwrap()),
        )
        .await?;
        ensure!(status == 200);
    }
    page.wait(
        "window.__pcs[0].connectionState === 'connected'",
        "connection",
        30,
    )
    .await?;
    let pair = page.eval("window.__pair()").await?;
    ensure!(
        pair["remote"] == "host" && pair["remoteAddress"] == "127.0.0.1",
        "Chrome did not use the trickled candidate: {pair}"
    );
    let (_, sent) = ex
        .wait_from(0, "a sent message", 15, |l| {
            l.text
                .strip_prefix("Sending '")
                .map(|r| r.trim_end_matches('\'').to_owned())
        })
        .await?;
    page.wait(
        &format!(
            "t.messages.some(m => m[0] === 'string' && m[1] === {})",
            js(&sent)
        ),
        "the offerer's text message",
        10,
    )
    .await?;
    page.eval("t.dc.send('from-chrome')").await?;
    ex.wait_line("Message from DataChannel: 'from-chrome'", 10)
        .await?;
    page.check_clean(&[])?;
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(a05_data_channels_offer, 60, data_channels_offer(false));
example_test!(
    a05_data_channels_offer_malformed_answer,
    60,
    data_channels_offer(true)
);

/// A05: an offerer whose answer service is missing fails within a bound.
async fn data_channels_offer_no_callback() -> Result<()> {
    let dead = format!("127.0.0.1:{}", free_port());
    let offer = format!("127.0.0.1:{}", free_port());
    let mut ex = Example::spawn(
        "data-channels-offer",
        &["--offer-address", &offer, "--answer-address", &dead],
    )
    .await?;
    let status = ex.wait_exit(15).await?;
    ensure!(
        !status.success(),
        "offerer exited successfully without an answer service"
    );
    Ok(())
}

example_test!(
    a05_data_channels_offer_no_callback,
    30,
    data_channels_offer_no_callback()
);

/// A06 data-channels-answer with Chrome as the offering side.
async fn data_channels_answer() -> Result<()> {
    let chrome = Chrome::launch("a06", &[]).await?;
    let page = chrome.open_local("a06", "").await?;
    let mut offer_service = Capture::bind().await?;
    let answer_port = free_port();
    let answer_addr = format!("127.0.0.1:{answer_port}");
    let mut ex = Example::spawn(
        "data-channels-answer",
        &[
            "--offer-address",
            &offer_service.addr().to_string(),
            "--answer-address",
            &answer_addr,
        ],
    )
    .await?;
    wait_listening(answer_port, 10).await?;
    let offer = page
        .run(
            r#"
            window.t = {messages: [], candidates: []};
            const pc = window.pc = new RTCPeerConnection();
            pc.onicecandidate = e => e.candidate && t.candidates.push(e.candidate.toJSON());
            t.dc = pc.createDataChannel("data");
            t.dc.onmessage = e => t.messages.push([typeof e.data, e.data]);
            await pc.setLocalDescription(await pc.createOffer());
            await gathered(pc);
            return {type: "offer", sdp: pc.localDescription.sdp};
            "#,
        )
        .await?;
    let (status, _) = post(&format!("http://{answer_addr}/sdp"), &offer.to_string()).await?;
    ensure!(status == 200);
    let answer: Value = serde_json::from_str(&offer_service.next("/sdp", 15).await?)?;
    ensure!(answer["type"] == "answer");
    page.eval(&format!("pc.setRemoteDescription({answer})"))
        .await?;
    let trickled = offer_service.next("/candidate", 10).await?;
    page.eval(&format!(
        "pc.addIceCandidate({{candidate: {}, sdpMid: '0'}})",
        js(&trickled)
    ))
    .await?;
    let ours = page
        .eval("t.candidates.filter(c => / udp /.test(c.candidate) && / host /.test(c.candidate))")
        .await?;
    for c in ours.as_array().context("candidates")? {
        post(
            &format!("http://{answer_addr}/candidate"),
            &loopback(c["candidate"].as_str().unwrap()),
        )
        .await?;
    }
    page.wait("pc.connectionState === 'connected'", "connection", 30)
        .await?;
    ex.wait_line("open", 15).await?;
    let (_, sent) = ex
        .wait_from(0, "a sent message", 15, |l| {
            l.text
                .strip_prefix("Sending '")
                .map(|r| r.trim_end_matches('\'').to_owned())
        })
        .await?;
    page.wait(
        &format!(
            "t.messages.some(m => m[0] === 'string' && m[1] === {})",
            js(&sent)
        ),
        "the answerer's text message",
        10,
    )
    .await?;
    page.eval("t.dc.send('from-chrome')").await?;
    ex.wait_line("Message from DataChannel: 'from-chrome'", 10)
        .await?;
    page.check_clean(&[])?;
    ensure!(ex.interrupt(15).await?.success());
    Ok(())
}

example_test!(a06_data_channels_answer, 60, data_channels_answer());

/// A05 + A06 together on custom addresses, the shipped native pairing.
async fn data_channels_offer_answer_pair() -> Result<()> {
    let offer_addr = format!("127.0.0.1:{}", free_port());
    let answer_port = free_port();
    let answer_addr = format!("127.0.0.1:{answer_port}");
    let args = [
        "--offer-address",
        &offer_addr,
        "--answer-address",
        &answer_addr,
    ];
    let mut answer = Example::spawn("data-channels-answer", &args).await?;
    wait_listening(answer_port, 10).await?;
    let mut offer = Example::spawn("data-channels-offer", &args).await?;
    let (_, sent) = offer
        .wait_from(0, "a sent message", 20, |l| {
            l.text
                .strip_prefix("Sending '")
                .map(|r| r.trim_end_matches('\'').to_owned())
        })
        .await?;
    answer
        .wait_line(&format!("Message from DataChannel: '{sent}'"), 10)
        .await?;
    let (_, back) = answer
        .wait_from(0, "a sent message", 15, |l| {
            l.text
                .strip_prefix("Sending '")
                .map(|r| r.trim_end_matches('\'').to_owned())
        })
        .await?;
    offer
        .wait_line(&format!("Message from DataChannel: '{back}'"), 10)
        .await?;
    ensure!(offer.interrupt(15).await?.success());
    ensure!(answer.interrupt(15).await?.success());
    Ok(())
}

example_test!(a05_a06_native_pair, 60, data_channels_offer_answer_pair());

/// A07 data-channels-simple: the bundled page offers channel "chat" through
/// /offer and /candidate.
async fn data_channels_simple() -> Result<()> {
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let ex = Example::spawn(
        "data-channels-simple",
        &["--addr", &format!("127.0.0.1:{port}")],
    )
    .await?;
    wait_listening(port, 10).await?;
    let (status, ctype, body) = get(&format!("{base}/")).await?;
    ensure!(
        status == 200
            && ctype.starts_with("text/html")
            && body.contains("createDataChannel(\"chat\")")
    );
    // Malformed signaling is rejected, and a candidate before any offer is
    // accepted and ignored.
    ensure!(post(&format!("{base}/offer"), "nope").await?.0 == 400);
    ensure!(post(&format!("{base}/candidate"), "nope").await?.0 == 400);
    let early =
        json!({"candidate": "candidate:1 1 udp 2122260223 127.0.0.1 9 typ host", "sdpMid": "0"});
    ensure!(
        post(&format!("{base}/candidate"), &early.to_string())
            .await?
            .0
            == 200
    );
    let chrome = Chrome::launch("a07", &[]).await?;
    let page = chrome.open(&format!("{base}/"), "").await?;
    let log = "document.getElementById('log').textContent";
    page.wait(
        &format!("{log}.includes('DataChannel opened')"),
        "channel open",
        30,
    )
    .await?;
    page.wait(
        &format!("{log}.includes('Server: Hello from Rust server!')"),
        "the server greeting",
        10,
    )
    .await?;
    for msg in ["a07-one", "a07-two"] {
        page.set_value("#msg", msg).await?;
        page.click("#sendBtn").await?;
        ex.wait_line(&format!("Received from 'chat': {msg}"), 10)
            .await?;
    }
    page.eval("channel.close()").await?;
    ex.wait_line("closed", 10).await?;
    // A reload offers again; the example replaces its peer.
    page.navigate(&format!("{base}/")).await?;
    page.wait(
        &format!("{log}.includes('Server: Hello from Rust server!')"),
        "the greeting on a second connection",
        30,
    )
    .await?;
    ensure!(
        ex.count("opened (Server)") == 2,
        "expected two channel openings"
    );
    page.set_value("#msg", "a07-again").await?;
    page.click("#sendBtn").await?;
    ex.wait_line("Received from 'chat': a07-again", 10).await?;
    page.check_clean(&[])?;
    Ok(())
}

example_test!(a07_data_channels_simple, 60, data_channels_simple());
