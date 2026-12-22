//! Google Chrome discovery shared by the browser test targets.
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

pub const INSTALL: &str =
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

/// Resolve `CHROME_BIN`, the macOS application path or `google-chrome` on PATH,
/// and confirm the executable runs.
pub fn resolve() -> Result<(PathBuf, String)> {
    let bin = PathBuf::from(executable(
        std::env::var_os("CHROME_BIN"),
        cfg!(target_os = "macos"),
    ));
    let version = version(&bin)?;
    Ok((bin, version))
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

/// The file in the directory of a case that has Chrome's error output.
pub fn log(dir: &Path) -> PathBuf {
    dir.join("chrome.log")
}

/// The end of Chrome's error output, for when it does not start.
pub fn last_output(dir: &Path) -> String {
    let text = std::fs::read(log(dir)).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}
