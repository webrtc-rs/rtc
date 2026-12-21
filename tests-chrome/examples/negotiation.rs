//! F01. The shipped pages control two Rust peers. In single-peer mode,
//! Chrome also supplies the competing offer and the actual SCTP endpoint.
use crate::{
    cdp::{Chrome, Page},
    http::{free_port, wait_listening},
    process::Example,
};
use anyhow::{Result, ensure};

const TARGET: &str = "perfect-negotiation";

async fn launch(role: Option<&str>) -> Result<(Example, String)> {
    let http = free_port();
    let addr = format!("127.0.0.1:{http}");
    let ws = format!("127.0.0.1:{}", free_port());
    let mut args = vec!["--http-addr", &addr, "--ws-addr", &ws];
    if let Some(r) = role {
        args.extend(["--single-peer", r]);
    }
    let ex =
        Example::spawn_with(TARGET, &args, &["examples/perfect-negotiation/index.html"]).await?;
    ex.wait_line("WebSocket signaling server listening", 10)
        .await?;
    if role.is_none() {
        wait_listening(http, 10).await?;
    }
    Ok((
        ex,
        if role.is_none() {
            format!("http://{addr}")
        } else {
            format!("ws://{ws}")
        },
    ))
}

async fn message(from: &Page, to: &Page, text: &str) -> Result<()> {
    from.set_value("#messageInput", text).await?;
    from.click("#sendBtn").await?;
    to.wait(
        &format!("document.getElementById('log').textContent.includes('Received: {text}')"),
        "message delivered",
        10,
    )
    .await
}

async fn pages(first: &str) -> Result<()> {
    let (mut ex, url) = launch(None).await?;
    let chrome = Chrome::launch("pages", &[]).await?;
    let a = chrome.open(&format!("{url}/polite"), "").await?;
    ex.wait_line("Polite peer connected", 10).await?;
    let b = chrome.open(&format!("{url}/impolite"), "").await?;
    ex.wait_line("Impolite peer connected", 10).await?;
    match first {
        "polite" => a.click("#connectBtn").await?,
        "impolite" => b.click("#connectBtn").await?,
        // Click both at once so the two offers cross.
        _ => {
            tokio::try_join!(a.click("#connectBtn"), b.click("#connectBtn"))?;
        }
    }
    ex.wait_line("[POLITE] Data channel '", 15).await?;
    ex.wait_line("[IMPOLITE] Data channel '", 15).await?;
    if first == "both" {
        // Both pages click at once, but the Rust peers relay in-process, so
        // the offers need not cross: one peer may answer the other's offer
        // before handling its own negotiation-needed event. Accept either
        // outcome, each complete. The `*_glare` cases force the collision.
        let collided = ex.count("rolling back local offer") + ex.count("Ignoring remote offer") > 0;
        let serialized = ["[POLITE] Sending Offer", "[IMPOLITE] Sending Offer"]
            .into_iter()
            .chain(["[POLITE] Sending Answer", "[IMPOLITE] Sending Answer"])
            .all(|line| ex.count(line) > 0);
        ensure!(
            collided || serialized,
            "simultaneous connect neither resolved a collision nor completed both offers: {}",
            ex.transcript()
        );
        eprintln!(
            "simultaneous connect {}",
            if collided { "collided" } else { "serialized" }
        );
    }
    for page in [&a, &b] {
        page.wait(
            "!document.querySelector('#sendBtn').disabled",
            "connected page",
            10,
        )
        .await?;
    }
    // Joining peer threads must not block the HTTP service.
    let (status, _, body) = crate::http::get(&format!("{url}/polite")).await?;
    ensure!(status == 200 && body.contains("connectBtn"));
    message(&a, &b, "first-a").await?;
    message(&b, &a, "first-b").await?;
    if std::env::var("CHROME_TEST_LOAD").as_deref() == Ok("extended") {
        for i in 0..12 {
            message(&a, &b, &format!("load-a-{i}")).await?;
            message(&b, &a, &format!("load-b-{i}")).await?;
        }
    }
    let initiator = if first == "impolite" { &b } else { &a };
    initiator.eval("ws.send('connect')").await?;
    ex.wait_line("Data channel already exists", 5).await?;
    let mark = ex.lines().len();
    tokio::try_join!(
        a.eval("ws.send('renegotiate')"),
        b.eval("ws.send('renegotiate')")
    )?;
    ex.wait_after(mark, "Sending Answer", 10).await?;
    ex.wait_after(mark, "[POLITE] Signaling state: Stable", 10)
        .await?;
    ex.wait_after(mark, "[IMPOLITE] Signaling state: Stable", 10)
        .await?;
    message(&a, &b, "after-a").await?;
    message(&b, &a, "after-b").await?;
    ensure!(ex.count("Created data channel") == if first == "both" { 2 } else { 1 });
    for page in [&a, &b] {
        page.eval("ws.close()").await?;
    }
    ensure!(ex.wait_exit(10).await?.success());
    Ok(())
}

async fn external(role: &str) -> Result<()> {
    let (mut ex, url) = launch(Some(role)).await?;
    let chrome = Chrome::launch(role, &[]).await?;
    let page = chrome.open_local(role, "").await?;
    page.run(&format!("window.ws=new WebSocket('{url}');"))
        .await?;
    page.run(
        r#"
        window.signals=[]; window.data=[]; window.received=[];
        ws.onmessage=e=>{
            const m=JSON.parse(e.data);
            if(m.type==="description") signals.push(m.description);
            if(m.type==="data") data.push(m.message);
        };
        window.pc=new RTCPeerConnection();
        pc.ondatachannel=e=>{window.dc=e.channel;dc.onmessage=m=>received.push(m.data);};
        window.description=d=>ws.send(JSON.stringify({type:"description",description:d}));
        window.answerOffer=async offer=>{
            await pc.setRemoteDescription(offer);
            await pc.setLocalDescription(await pc.createAnswer());
            description(await gathered(pc));
        };
        await waitFor(()=>ws.readyState===1,"WebSocket");
        ws.send("connect");
        await waitFor(()=>signals.length,"first offer");
        await answerOffer(signals.shift());
    "#,
    )
    .await?;
    page.wait("window.dc?.readyState==='open'", "open channel", 15)
        .await?;
    ex.wait_line("opened", 10).await?;
    for phase in ["initial", "after"] {
        page.run(&format!(r#"
            dc.send("chrome-{phase}");
            ws.send(JSON.stringify({{type:"message",message:"rust-{phase}"}}));
            await waitFor(()=>data.includes("chrome-{phase}") && received.includes("rust-{phase}"),"round trip");
        "#)).await?;
        if phase == "after" {
            break;
        }
        // Hold Chrome's offer until the Rust peer has committed its own.
        page.run(
            r#"
            await pc.setLocalDescription(await pc.createOffer());
            ws.send("renegotiate");
            await waitFor(()=>signals.length,"crossed offer");
            window.crossed=signals.shift();
            description(pc.localDescription);
        "#,
        )
        .await?;
        if role == "polite" {
            ex.wait_line("rolling back local offer", 5).await?;
            page.run("await waitFor(()=>signals.length,'answer'); await pc.setRemoteDescription(signals.shift());").await?;
        } else {
            ex.wait_line("Ignoring remote offer", 5).await?;
            page.run(r#"
                ws.send(JSON.stringify({type:"candidate",candidate:{candidate:"invalid candidate",sdpMid:"0"}}));
                await pc.setLocalDescription({type:"rollback"});
                await answerOffer(crossed);
            "#).await?;
            ex.wait_line("Ignoring ICE candidate", 5).await?;
        }
        page.wait("pc.signalingState==='stable'", "stable after collision", 5)
            .await?;
    }
    page.eval("ws.close()").await?;
    ensure!(ex.wait_exit(10).await?.success());
    page.check_clean(&[])
}
example_test!(f01_polite_connect, 70, pages("polite"));
example_test!(f01_impolite_connect, 70, pages("impolite"));
example_test!(f01_both_connect, 70, pages("both"));
example_test!(f01_polite_glare, 70, external("polite"));
example_test!(f01_impolite_glare, 70, external("impolite"));
