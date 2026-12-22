use super::*;
use crate::network_type::determine_network_type;
use crate::rand::generate_cand_id;
use shared::error::*;

/// The config required to create a new `CandidateServerReflexive`.
#[derive(Default)]
#[non_exhaustive]
pub struct CandidateServerReflexiveConfig {
    /// The fields shared by every candidate type.
    pub base_config: CandidateConfig,

    /// The base address this candidate was derived from, reported as `raddr`.
    pub rel_addr: String,
    /// The base port, reported as `rport`.
    pub rel_port: u16,

    /// The server this candidate was gathered from.
    pub url: Option<String>,
}

impl CandidateServerReflexiveConfig {
    /// Sets [`base_config`](Self::base_config).
    pub fn with_base_config(mut self, base_config: CandidateConfig) -> Self {
        self.base_config = base_config;
        self
    }

    /// Sets [`rel_addr`](Self::rel_addr).
    pub fn with_rel_addr(mut self, rel_addr: String) -> Self {
        self.rel_addr = rel_addr;
        self
    }

    /// Sets [`rel_port`](Self::rel_port).
    pub fn with_rel_port(mut self, rel_port: u16) -> Self {
        self.rel_port = rel_port;
        self
    }

    /// Sets [`url`](Self::url).
    pub fn with_url(mut self, url: String) -> Self {
        self.url = Some(url);
        self
    }
}

impl CandidateServerReflexiveConfig {
    /// Creates a new server reflective candidate.
    pub fn new_candidate_server_reflexive(self) -> Result<Candidate> {
        let mut candidate_id = self.base_config.candidate_id;
        if candidate_id.is_empty() {
            candidate_id = generate_cand_id();
        }

        let ip: IpAddr = match self.base_config.address.parse() {
            Ok(ip) => ip,
            Err(_) => return Err(Error::ErrAddressParseFailed),
        };
        let network_type = determine_network_type(&self.base_config.network, &ip)?;

        Ok(Candidate {
            id: candidate_id,
            network_type,
            candidate_type: CandidateType::ServerReflexive,
            address: self.base_config.address,
            port: self.base_config.port,
            resolved_addr: SocketAddr::new(ip, self.base_config.port),
            component: self.base_config.component,
            foundation_override: self.base_config.foundation,
            priority_override: self.base_config.priority,
            related_address: Some(CandidateRelatedAddress {
                address: self.rel_addr,
                port: self.rel_port,
            }),
            url: self.url,
            ..Candidate::default()
        })
    }
}
