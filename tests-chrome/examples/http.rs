//! HTTP helpers: a client for example routes and a capturing server that
//! stands in for the other side of an HTTP-signaled demo.
use anyhow::{Context, Result};
use hyper::{
    Body, Client, Method, Request, Response, Server, StatusCode,
    service::{make_service_fn, service_fn},
};
use std::{convert::Infallible, net::SocketAddr, time::Duration};
use tokio::{sync::mpsc, time::timeout};

/// A port that was free when asked. Examples bind it shortly afterwards.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .expect("allocating a loopback port")
}

pub async fn request(method: Method, url: &str, body: &str) -> Result<(u16, String, String)> {
    let req = Request::builder()
        .method(method)
        .uri(url)
        .header("content-type", "application/json")
        .body(Body::from(body.to_owned()))?;
    let res = timeout(Duration::from_secs(15), Client::new().request(req))
        .await
        .with_context(|| format!("{url} timed out"))?
        .with_context(|| format!("requesting {url}"))?;
    let status = res.status().as_u16();
    let ctype = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = hyper::body::to_bytes(res.into_body()).await?;
    Ok((status, ctype, String::from_utf8_lossy(&bytes).into_owned()))
}

pub async fn post(url: &str, body: &str) -> Result<(u16, String)> {
    let (s, _, b) = request(Method::POST, url, body).await?;
    Ok((s, b))
}

pub async fn get(url: &str) -> Result<(u16, String, String)> {
    request(Method::GET, url, "").await
}

/// Wait until something accepts connections on the port.
pub async fn wait_listening(port: u16, seconds: u64) -> Result<()> {
    timeout(Duration::from_secs(seconds), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .with_context(|| format!("nothing listened on port {port} within {seconds}s"))
}

/// Records every POST as (path, body) and answers 200.
pub struct Capture {
    pub port: u16,
    rx: mpsc::UnboundedReceiver<(String, String)>,
    seen: Vec<(String, String)>,
}

impl Capture {
    pub async fn bind() -> Result<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let make = make_service_fn(move |_| {
            let tx = tx.clone();
            async move {
                Ok::<_, Infallible>(service_fn(move |req: Request<Body>| {
                    let tx = tx.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = hyper::body::to_bytes(req.into_body())
                            .await
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        let _ = tx.send((path, body));
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Body::empty())
                                .unwrap(),
                        )
                    }
                }))
            }
        });
        let server = Server::from_tcp(listener)?.serve(make);
        tokio::spawn(server);
        Ok(Self {
            port,
            rx,
            seen: vec![],
        })
    }

    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    /// The next POST to `path`, keeping others for later calls.
    pub async fn next(&mut self, path: &str, seconds: u64) -> Result<String> {
        if let Some(i) = self.seen.iter().position(|(p, _)| p == path) {
            return Ok(self.seen.remove(i).1);
        }
        timeout(Duration::from_secs(seconds), async {
            while let Some((p, b)) = self.rx.recv().await {
                if p == path {
                    return Ok(b);
                }
                self.seen.push((p, b));
            }
            anyhow::bail!("capture server closed")
        })
        .await
        .with_context(|| format!("no POST {path} within {seconds}s"))?
    }

    /// Every POST to `path` received so far, without waiting.
    pub fn drain(&mut self, path: &str) -> Vec<String> {
        while let Ok(item) = self.rx.try_recv() {
            self.seen.push(item);
        }
        let (hit, keep): (Vec<_>, Vec<_>) = self.seen.drain(..).partition(|(p, _)| p == path);
        self.seen = keep;
        hit.into_iter().map(|(_, b)| b).collect()
    }
}

/// Replace a candidate's connection address with loopback, keeping the port.
/// Chrome hides host addresses behind .local names that nothing here resolves.
pub fn loopback(candidate: &str) -> String {
    let mut parts: Vec<&str> = candidate.split(' ').collect();
    if parts.len() > 4 {
        parts[4] = "127.0.0.1";
    }
    parts.join(" ")
}
