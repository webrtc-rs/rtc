use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

const INSTALL: &str =
    "Google Chrome must be installed. Set CHROME_BIN to the Google Chrome executable.";

fn executable(explicit: Option<OsString>, mac: bool) -> OsString {
    explicit.filter(|v| !v.is_empty()).unwrap_or_else(|| {
        if mac {
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into()
        } else {
            "google-chrome".into()
        }
    })
}

pub(super) struct Browser {
    pub dir: PathBuf,
    child: Option<Child>,
}

fn version(bin: &Path) -> Result<String> {
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .with_context(|| format!("{INSTALL} Tried {}", bin.display()))?;
    ensure!(
        out.status.success(),
        "{INSTALL} {} --version returned {}",
        bin.display(),
        out.status
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

impl Browser {
    pub fn launch(port: u16, token: &str, case: &str) -> Result<Self> {
        let bin = PathBuf::from(executable(
            std::env::var_os("CHROME_BIN"),
            cfg!(target_os = "macos"),
        ));
        eprintln!("{case} using {} ({})", bin.display(), version(&bin)?);
        let dir = std::env::temp_dir().join(format!("rtc-chrome-{:032x}", rand::random::<u128>()));
        fs::create_dir(&dir)?;
        let mut browser = Self { dir, child: None };
        let page = browser.dir.join("index.html");
        fs::write(
            &page,
            format!(
                r#"<!doctype html><meta charset="utf-8"><body>
<script>const port={port}, token="{token}", scenario="{case}";</script>
<script src="media.js"></script><script src="peer.js"></script>"#
            ),
        )?;
        fs::write(browser.dir.join("peer.js"), include_str!("../web/peer.js"))?;
        fs::write(
            browser.dir.join("media.js"),
            include_str!("../web/media.js"),
        )?;
        browser.child = Some(
            Command::new(bin)
                .args([
                    "--headless=new",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-background-networking",
                    "--disable-gpu",
                    "--autoplay-policy=no-user-gesture-required",
                ])
                .arg(format!(
                    "--user-data-dir={}",
                    browser.dir.join("profile").display()
                ))
                .arg(page)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("starting headless Google Chrome")?,
        );
        Ok(browser)
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("Chrome profile cleanup failed: {e}");
        }
    }
}

#[test]
fn chrome_discovery() {
    assert_eq!(
        executable(None, true),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    );
    assert_eq!(executable(Some("".into()), false), "google-chrome");
    assert_eq!(executable(Some("custom".into()), true), "custom");
    assert!(
        version(Path::new("/nonexistent/rtc/chrome"))
            .unwrap_err()
            .to_string()
            .contains(INSTALL)
    );
}
