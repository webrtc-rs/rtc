#[cfg(test)]
mod uri_test;

use shared::error::*;

use std::fmt;

// SCHEME definitions from RFC 7064 Section 3.2.

/// The `stun:` URI scheme.
pub const SCHEME: &str = "stun";
/// The `stuns:` URI scheme, for STUN over TLS or DTLS.
pub const SCHEME_SECURE: &str = "stuns";

// URI as defined in RFC 7064.
#[derive(PartialEq, Eq, Debug)]
/// A parsed `stun:` or `stuns:` URI.
#[non_exhaustive]
pub struct Uri {
    /// The scheme, `stun` or `stuns`.
    pub scheme: String,
    /// The server host name or address.
    pub host: String,
    /// The port, if the URI specified one.
    pub port: Option<u16>,
}

impl fmt::Display for Uri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = if self.host.contains("::") {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };

        if let Some(port) = self.port {
            write!(f, "{}:{}:{}", self.scheme, host, port)
        } else {
            write!(f, "{}:{}", self.scheme, host)
        }
    }
}

impl Uri {
    /// Parse_uri parses URI from string.
    pub fn parse_uri(raw: &str) -> Result<Self> {
        // work around for url crate
        if raw.contains("//") {
            return Err(Error::ErrInvalidUrl);
        }

        let mut s = raw.to_string();
        let pos = raw.find(':');
        let p = pos.ok_or(Error::ErrSchemeType)?;
        s.replace_range(p..p + 1, "://");

        let raw_parts = url::Url::parse(&s)?;

        let scheme = raw_parts.scheme().into();
        if scheme != SCHEME && scheme != SCHEME_SECURE {
            return Err(Error::ErrSchemeType);
        }

        let host = raw_parts
            .host_str()
            .ok_or(Error::ErrHost)?
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();

        let port = raw_parts.port();

        Ok(Uri { scheme, host, port })
    }
}
