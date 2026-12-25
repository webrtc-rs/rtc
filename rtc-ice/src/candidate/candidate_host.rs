use super::*;
use crate::rand::generate_cand_id;

/// The config required to create a new `CandidateHost`.
#[derive(Default)]
#[non_exhaustive]
pub struct CandidateHostConfig {
    /// The fields shared by every candidate type.
    pub base_config: CandidateConfig,

    /// The TCP role, for ICE-TCP host candidates.
    pub tcp_type: TcpType,
}

impl CandidateHostConfig {
    /// Sets [`base_config`](Self::base_config).
    pub fn with_base_config(mut self, base_config: CandidateConfig) -> Self {
        self.base_config = base_config;
        self
    }

    /// Sets [`tcp_type`](Self::tcp_type).
    pub fn with_tcp_type(mut self, tcp_type: TcpType) -> Self {
        self.tcp_type = tcp_type;
        self
    }
}

impl CandidateHostConfig {
    /// Creates a new host candidate.
    pub fn new_candidate_host(self) -> Result<Candidate> {
        let mut candidate_id = self.base_config.candidate_id;
        if candidate_id.is_empty() {
            candidate_id = generate_cand_id();
        }

        let (resolved_addr, network_type) = if !self.base_config.address.ends_with(".local") {
            let ip: IpAddr = match self.base_config.address.parse() {
                Ok(ip) => ip,
                Err(_) => return Err(Error::ErrAddressParseFailed),
            };
            (
                SocketAddr::new(ip, self.base_config.port),
                determine_network_type(&self.base_config.network, &ip)?,
            )
        } else {
            // The family is not known before the name is resolved; see `Candidate::set_ip`.
            let unresolved = IpAddr::from([0, 0, 0, 0]);
            (
                SocketAddr::new(unresolved, 0),
                determine_network_type(&self.base_config.network, &unresolved)
                    .unwrap_or(NetworkType::Udp4),
            )
        };

        Ok(Candidate {
            id: candidate_id,
            network_type,
            candidate_type: CandidateType::Host,
            address: self.base_config.address,
            port: self.base_config.port,
            resolved_addr,
            component: self.base_config.component,
            foundation_override: self.base_config.foundation,
            priority_override: self.base_config.priority,
            network: self.base_config.network,
            tcp_type: self.tcp_type,
            ..Candidate::default()
        })
    }
}
