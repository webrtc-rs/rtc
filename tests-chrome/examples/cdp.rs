//! A minimal Chrome DevTools Protocol client. Each case launches its own
//! headless Chrome with a private profile, fake capture devices and no
//! external network services, then drives pages through `Runtime.evaluate`.
use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    process::{Child, Command},
    sync::{mpsc, oneshot},
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::{connect_async, tungstenite::Message};

/// Installed before any page script. It records page errors, dialogs and every
/// RTCPeerConnection, and removes ICE servers so no case depends on public
/// STUN or TURN. A case that needs a local server sets `window.__iceServers`
/// through `Page::init`.
const INIT: &str = include_str!("web/init.js");

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

struct Inner {
    out: mpsc::UnboundedSender<String>,
    pending: Pending,
    next: AtomicU64,
    /// Exceptions, failed requests and console errors per session.
    problems: Arc<Mutex<HashMap<String, Vec<String>>>>,
}

impl Inner {
    async fn call(&self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut msg = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            msg["sessionId"] = json!(s);
        }
        self.out
            .send(msg.to_string())
            .map_err(|_| anyhow!("DevTools connection closed"))?;
        timeout(Duration::from_secs(60), rx)
            .await
            .with_context(|| format!("DevTools {method} timed out"))?
            .map_err(|_| anyhow!("DevTools connection closed during {method}"))?
    }
}

pub struct Chrome {
    inner: Arc<Inner>,
    child: Child,
    pub dir: PathBuf,
    pub version: String,
}

/// Launch flag, not passed to Chrome, that leaves out the fake capture
/// devices and auto-granted media permission. Granted media permission makes
/// Chrome expose interface addresses instead of mDNS host names.
pub const NO_FAKE_MEDIA: &str = "--rtc-test-no-fake-media";

impl Chrome {
    pub async fn launch(case: &str, extra: &[&str]) -> Result<Self> {
        let fake_media = !extra.contains(&NO_FAKE_MEDIA);
        let extra: Vec<&str> = extra
            .iter()
            .copied()
            .filter(|a| *a != NO_FAKE_MEDIA)
            .collect();
        let (bin, version) = crate::chrome_bin::resolve()?;
        eprintln!("{case} using {} ({version})", bin.display());
        let dir = std::env::temp_dir().join(format!("rtc-example-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&dir)?;
        let profile = dir.join("profile");
        let mut cmd = Command::new(&bin);
        cmd.args([
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-gpu",
            "--disable-extensions",
            "--autoplay-policy=no-user-gesture-required",
            // Pages of one case share a window; those behind it must keep
            // their timers, canvases and media at full rate.
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--disable-backgrounding-occluded-windows",
            "--allow-file-access-from-files",
            "--remote-debugging-port=0",
        ])
        .args(if fake_media {
            &[
                "--use-fake-device-for-media-stream",
                "--use-fake-ui-for-media-stream",
            ][..]
        } else {
            &[]
        })
        .args(&extra)
        .arg(format!("--user-data-dir={}", profile.display()))
        .arg("about:blank")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(crate::chrome_bin::log(&dir))?)
        .kill_on_drop(true);
        let mut child = cmd.spawn().context("starting headless Google Chrome")?;
        let port_file = profile.join("DevToolsActivePort");
        let text = timeout(Duration::from_secs(20), async {
            loop {
                if let Ok(t) = std::fs::read_to_string(&port_file)
                    && t.lines().count() >= 2
                {
                    return Ok(t);
                }
                if let Some(status) = child.try_wait()? {
                    bail!("Chrome ended with {status}");
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("Chrome did not open its DevTools port within 20 seconds")
        .flatten()
        .with_context(|| {
            let output = crate::chrome_bin::last_output(&dir);
            format!("Chrome did not start. Its error output:\n{output}")
        })?;
        let mut lines = text.lines();
        let port = lines.next().unwrap().trim();
        let path = lines.next().unwrap().trim();
        let (ws, _) = connect_async(format!("ws://127.0.0.1:{port}{path}"))
            .await
            .context("connecting to the DevTools browser endpoint")?;
        let (mut sink, mut stream) = ws.split();
        let (out, mut out_rx) = mpsc::unbounded_channel::<String>();
        let pending: Pending = Arc::default();
        let problems: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::default();
        tokio::spawn(async move {
            while let Some(m) = out_rx.recv().await {
                if sink.send(Message::Text(m.into())).await.is_err() {
                    break;
                }
            }
        });
        let (p, q) = (pending.clone(), problems.clone());
        tokio::spawn(async move {
            while let Some(Ok(msg)) = stream.next().await {
                let Ok(text) = msg.to_text() else { continue };
                let Ok(v) = serde_json::from_str::<Value>(text) else {
                    continue;
                };
                if let Some(id) = v["id"].as_u64() {
                    if let Some(tx) = p.lock().unwrap().remove(&id) {
                        let r = if let Some(e) = v.get("error") {
                            Err(anyhow!("DevTools error: {e}"))
                        } else {
                            Ok(v["result"].clone())
                        };
                        let _ = tx.send(r);
                    }
                    continue;
                }
                let session = v["sessionId"].as_str().unwrap_or_default().to_owned();
                let params = &v["params"];
                let problem = match v["method"].as_str() {
                    Some("Runtime.exceptionThrown") => {
                        let d = &params["exceptionDetails"];
                        Some(format!(
                            "exception: {} {}",
                            d["text"].as_str().unwrap_or_default(),
                            d["exception"]["description"].as_str().unwrap_or_default()
                        ))
                    }
                    Some("Network.loadingFailed")
                        if params["canceled"] != json!(true)
                            && params["blockedReason"].is_null() =>
                    {
                        Some(format!(
                            "request failed: {} {}",
                            params["type"].as_str().unwrap_or_default(),
                            params["errorText"].as_str().unwrap_or_default()
                        ))
                    }
                    Some("Page.javascriptDialogOpening") => Some(format!(
                        "dialog: {}",
                        params["message"].as_str().unwrap_or_default()
                    )),
                    // The init script reports the version of every connection.
                    Some("Runtime.consoleAPICalled")
                        if params["args"][0]["value"] == "CHROME_DTLS" =>
                    {
                        let version = params["args"][1]["value"].as_str().unwrap_or("none");
                        eprintln!("CHROME_DTLS {version}");
                        let expected = crate::process::expected_tls_version();
                        (version != expected)
                            .then(|| format!("DTLS version {version}, expected {expected}"))
                    }
                    _ => None,
                };
                if let Some(problem) = problem {
                    q.lock().unwrap().entry(session).or_default().push(problem);
                }
            }
        });
        eprintln!("CHROME_STARTED {case}");
        Ok(Self {
            inner: Arc::new(Inner {
                out,
                pending,
                next: AtomicU64::new(1),
                problems,
            }),
            child,
            dir,
            version,
        })
    }

    /// Open a new tab, install the init script and navigate to `url`.
    pub async fn open(&self, url: &str, init: &str) -> Result<Page> {
        let target = self
            .inner
            .call(None, "Target.createTarget", json!({"url": "about:blank"}))
            .await?;
        let target_id = target["targetId"].as_str().context("targetId")?.to_owned();
        let attached = self
            .inner
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
            )
            .await?;
        let session = attached["sessionId"]
            .as_str()
            .context("sessionId")?
            .to_owned();
        let page = Page {
            inner: self.inner.clone(),
            session,
        };
        for domain in ["Runtime", "Page", "Network"] {
            page.send(&format!("{domain}.enable"), json!({})).await?;
        }
        page.send(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({"source": format!("{init}\n{INIT}")}),
        )
        .await?;
        page.navigate(url).await?;
        Ok(page)
    }

    /// Serve a checked-in jsfiddle demo the way jsfiddle assembles it and open it.
    pub async fn open_fiddle(&self, example: &str, init: &str) -> Result<Page> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join(example)
            .join("jsfiddle");
        let read = |f: &str| std::fs::read_to_string(src.join(f));
        let html = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><style>{}</style></head>\
             <body>{}<script>{}</script></body></html>",
            read("demo.css").unwrap_or_default(),
            read("demo.html")?,
            read("demo.js")?
        );
        let page = self.dir.join(format!("{example}.html"));
        std::fs::write(&page, html)?;
        self.open(&format!("file://{}", page.display()), init).await
    }

    /// Stop (or continue) this Chrome and every process it started, so its
    /// transports stop acknowledging. Only this case's processes are signaled.
    pub fn freeze(&self, stop: bool) -> Result<()> {
        let root = self.child.id().context("Chrome exited")?;
        let table = std::process::Command::new("ps")
            .args(["-A", "-o", "pid=,ppid="])
            .output()?;
        let pairs: Vec<(u32, u32)> = String::from_utf8_lossy(&table.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace().map(|v| v.parse::<u32>().ok());
                Some((it.next()??, it.next()??))
            })
            .collect();
        let mut tree = vec![root];
        let mut i = 0;
        while i < tree.len() {
            let parent = tree[i];
            tree.extend(
                pairs
                    .iter()
                    .filter(|(_, pp)| *pp == parent)
                    .map(|(p, _)| *p),
            );
            i += 1;
        }
        let signal = if stop { "-STOP" } else { "-CONT" };
        let mut cmd = std::process::Command::new("kill");
        cmd.arg(signal);
        for pid in &tree {
            cmd.arg(pid.to_string());
        }
        ensure!(cmd.status()?.success(), "kill {signal} failed");
        Ok(())
    }

    /// Open a local page carrying the driver helpers, for demos that only link
    /// to a remote page.
    pub async fn open_local(&self, name: &str, init: &str) -> Result<Page> {
        let html = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>\
             <script>{}</script></body></html>",
            include_str!("web/driver.js")
        );
        let page = self.dir.join(format!("{name}.html"));
        std::fs::write(&page, html)?;
        self.open(&format!("file://{}", page.display()), init).await
    }
}

impl Drop for Chrome {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        // Chrome may still hold profile files briefly after the kill signal.
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        eprintln!("Chrome profile cleanup failed: {}", self.dir.display());
    }
}

#[derive(Clone)]
pub struct Page {
    inner: Arc<Inner>,
    session: String,
}

impl Page {
    async fn send(&self, method: &str, params: Value) -> Result<Value> {
        self.inner.call(Some(&self.session), method, params).await
    }

    pub async fn navigate(&self, url: &str) -> Result<()> {
        let r = self.send("Page.navigate", json!({"url": url})).await?;
        ensure!(
            r["errorText"].is_null(),
            "navigating to {url}: {}",
            r["errorText"]
        );
        self.wait("document.readyState === 'complete'", "page load", 20)
            .await
    }

    /// Evaluate an expression, awaiting a returned promise.
    pub async fn eval(&self, expr: &str) -> Result<Value> {
        let r = self
            .send(
                "Runtime.evaluate",
                json!({"expression": expr, "awaitPromise": true, "returnByValue": true}),
            )
            .await?;
        if let Some(d) = r.get("exceptionDetails") {
            bail!(
                "page script failed: {} {}\n  in: {}",
                d["text"].as_str().unwrap_or_default(),
                d["exception"]["description"].as_str().unwrap_or_default(),
                expr.chars().take(300).collect::<String>()
            );
        }
        Ok(r["result"]["value"].clone())
    }

    /// Run statements as the body of an async function and return its result.
    pub async fn run(&self, body: &str) -> Result<Value> {
        self.eval(&format!("(async () => {{ {body} \n}})()")).await
    }

    pub async fn eval_str(&self, expr: &str) -> Result<String> {
        Ok(self
            .eval(expr)
            .await?
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// Poll a JavaScript predicate until it is truthy.
    pub async fn wait(&self, expr: &str, what: &str, seconds: u64) -> Result<()> {
        let until = Instant::now() + Duration::from_secs(seconds);
        loop {
            let v = self.eval(expr).await?;
            if !(v.is_null() || v == json!(false) || v == json!(0) || v == json!("")) {
                return Ok(());
            }
            if Instant::now() > until {
                bail!(
                    "timed out after {seconds}s waiting for {what}. Page: {}. Problems: {:?}",
                    self.eval_str("window.__state ? window.__state() : ''")
                        .await
                        .unwrap_or_default(),
                    self.problems()
                );
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    pub async fn click(&self, selector: &str) -> Result<()> {
        let sel = serde_json::to_string(selector)?;
        self.eval(&format!(
            "(() => {{ const e = document.querySelector({sel}); \
             if (!e) throw new Error('no element ' + {sel}); e.click(); return true; }})()"
        ))
        .await?;
        Ok(())
    }

    pub async fn set_value(&self, selector: &str, value: &str) -> Result<()> {
        let sel = serde_json::to_string(selector)?;
        let val = serde_json::to_string(value)?;
        self.eval(&format!(
            "(() => {{ const e = document.querySelector({sel}); \
             if (!e) throw new Error('no element ' + {sel}); e.value = {val}; \
             e.dispatchEvent(new Event('input', {{bubbles: true}})); return true; }})()"
        ))
        .await?;
        Ok(())
    }

    /// Page exceptions, failed requests and dialogs recorded so far.
    pub fn problems(&self) -> Vec<String> {
        self.inner
            .problems
            .lock()
            .unwrap()
            .get(&self.session)
            .cloned()
            .unwrap_or_default()
    }

    /// Fail on any recorded problem except those matching `allowed`.
    pub fn check_clean(&self, allowed: &[&str]) -> Result<()> {
        let bad: Vec<_> = self
            .problems()
            .into_iter()
            .filter(|p| !allowed.iter().any(|a| p.contains(a)))
            .collect();
        ensure!(bad.is_empty(), "page problems: {bad:?}");
        Ok(())
    }
}
