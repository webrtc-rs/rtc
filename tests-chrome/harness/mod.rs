mod browser;
#[path = "../chrome_bin.rs"]
mod chrome_bin;
mod files;
mod peer;
mod reports;
use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use rtc::sansio::Protocol;
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::{
    net::TcpListener,
    time::{MissedTickBehavior, interval, timeout},
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
    },
};

#[derive(Deserialize, Debug)]
#[serde(rename_all = "snake_case")]
enum Command {
    Hello,
    End,
    Offer,
    Answer,
    Remote,
    Candidate,
    Send,
    Close,
    Snapshot,
    Stop,
    Hold,
    Resume,
    New,
    Replace,
    Done,
    Failed,
}

#[derive(Deserialize)]
struct RequestFrame {
    version: u8,
    session: String,
    id: u64,
    generation: u32,
    op: Command,
    #[serde(default)]
    arg: String,
}

pub async fn run(case: &str) -> Result<()> {
    timeout(Duration::from_secs(90), session(case))
        .await
        .context("Chrome case exceeded 90 seconds")?
}

async fn session(case: &str) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let token = format!("{:032x}", rand::random::<u128>());
    let browser = browser::Browser::launch(listener.local_addr()?.port(), &token, case)?;
    let mut ws = timeout(Duration::from_secs(15), async {
        let (stream, _) = listener.accept().await?;
        accept_hdr_async(stream, |request: &Request, response: Response| {
            if !matches!(
                request
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok()),
                Some("file://" | "null")
            ) {
                return Err(Response::builder().status(403).body(None).unwrap());
            }
            Ok(response)
        })
        .await
        .context("Chrome WebSocket handshake")
    })
    .await
    .with_context(|| {
        let output = chrome_bin::last_output(&browser.dir);
        format!("Chrome did not connect within 15 seconds. Its error output:\n{output}")
    })??;
    drop(listener);
    let mut peer = peer::Peer::new(case, &browser.dir).await?;
    let mut tick = interval(Duration::from_millis(20));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut buf = vec![0; 65536];
    let mut id = 0;
    let mut generation = 0;
    loop {
        let deadline = peer
            .pc
            .poll_timeout()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(90));
        tokio::select! {
            msg = ws.next() => {
                let msg = msg.context("Chrome disconnected")??;
                let req: RequestFrame = serde_json::from_str(msg.to_text()?)?;
                id += 1;
                ensure!(req.version == 1 && req.id == id && req.session == token, "invalid signaling envelope");
                ensure!(matches!(req.op, Command::Hello) == (id == 1), "unexpected handshake");
                if matches!(req.op, Command::Offer | Command::Remote) {
                    generation += 1;
                }
                ensure!(req.generation == generation, "stale signaling generation");
                let done = matches!(req.op, Command::Done);
                let value = match req.op {
                    Command::Done | Command::Hello => Value::Null,
                    Command::Failed => bail!("Chrome {case}: {}. rtc observations: {}", req.arg, peer.snapshot()),
                    op => peer.command(op, req.arg)?,
                };
                let reply = json!({"id": id, "generation": generation, "value": value});
                ws.send(Message::Text(reply.to_string().into())).await?;
                if done {
                    return peer.finish();
                }
            }
            incoming = peer.socket.recv_from(&mut buf) => {
                let (n, addr) = incoming?;
                peer.receive(&buf[..n], addr)?;
            }
            _ = tokio::time::sleep_until(deadline.into()) => peer.pc.handle_timeout(Instant::now())?,
            _ = tick.tick() => peer.media(Instant::now())?,
        }
        peer.drain().await?;
    }
}
