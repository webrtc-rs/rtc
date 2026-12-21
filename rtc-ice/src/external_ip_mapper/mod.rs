//! 1:1 NAT mapping from local to external IP addresses.

#[cfg(test)]
mod external_ip_mapper_test;

use std::collections::HashMap;
use std::net::IpAddr;

use crate::candidate::CandidateType;
use shared::error::*;

fn parse_ip(ip: &str) -> Result<IpAddr> {
    ip.parse().map_err(|_| Error::ErrInvalidNat1to1IpMapping)
}

/// The mapping of local to external IP addresses for one address family.
#[derive(Default, PartialEq, Debug)]
pub(crate) struct IpMapping {
    /// The external IP every local IP maps to, when one was given without a local IP.
    ip_sole: Option<IpAddr>,
    /// Local-to-external IP mapping.
    ip_map: HashMap<IpAddr, IpAddr>,
}

impl IpMapping {
    fn set_sole_ip(&mut self, ip: IpAddr) -> Result<()> {
        if self.ip_sole.is_some() || !self.ip_map.is_empty() {
            return Err(Error::ErrInvalidNat1to1IpMapping);
        }
        self.ip_sole = Some(ip);
        Ok(())
    }

    fn add_ip_mapping(&mut self, loc_ip: IpAddr, ext_ip: IpAddr) -> Result<()> {
        if self.ip_sole.is_some() || self.ip_map.contains_key(&loc_ip) {
            return Err(Error::ErrInvalidNat1to1IpMapping);
        }
        self.ip_map.insert(loc_ip, ext_ip);
        Ok(())
    }

    fn find_external_ip(&self, loc_ip: IpAddr) -> Option<IpAddr> {
        self.ip_sole.or_else(|| self.ip_map.get(&loc_ip).copied())
    }
}

/// Maps local IP addresses to the external ones given by `nat_1to1_ips`.
///
/// Each entry is either `external` — the one external IP of its family, used for every local IP
/// of that family — or `external/local`, mapping one local IP. The two forms cannot be mixed
/// within a family.
#[derive(Debug)]
pub(crate) struct ExternalIpMapper {
    ipv4_mapping: IpMapping,
    ipv6_mapping: IpMapping,
    pub(crate) candidate_type: CandidateType,
}

impl ExternalIpMapper {
    /// Builds a mapper, or `None` when `ips` is empty. An unspecified `candidate_type` means
    /// [`CandidateType::Host`].
    pub(crate) fn new(candidate_type: CandidateType, ips: &[String]) -> Result<Option<Self>> {
        if ips.is_empty() {
            return Ok(None);
        }
        let candidate_type = match candidate_type {
            CandidateType::Unspecified | CandidateType::Host => CandidateType::Host,
            CandidateType::ServerReflexive => CandidateType::ServerReflexive,
            _ => return Err(Error::ErrUnsupportedNat1to1IpCandidateType),
        };

        let mut mapper = Self {
            ipv4_mapping: IpMapping::default(),
            ipv6_mapping: IpMapping::default(),
            candidate_type,
        };

        for entry in ips {
            let (ext_ip, loc_ip) = match entry.split_once('/') {
                Some((ext, loc)) => (parse_ip(ext)?, Some(parse_ip(loc)?)),
                None => (parse_ip(entry)?, None),
            };
            let mapping = if ext_ip.is_ipv4() {
                &mut mapper.ipv4_mapping
            } else {
                &mut mapper.ipv6_mapping
            };
            match loc_ip {
                None => mapping.set_sole_ip(ext_ip)?,
                Some(loc_ip) if loc_ip.is_ipv4() == ext_ip.is_ipv4() => {
                    mapping.add_ip_mapping(loc_ip, ext_ip)?
                }
                Some(_) => return Err(Error::ErrInvalidNat1to1IpMapping),
            }
        }

        Ok(Some(mapper))
    }

    /// The external IP for `loc_ip`, if the mapping has one.
    pub(crate) fn find_external_ip(&self, loc_ip: IpAddr) -> Option<IpAddr> {
        if loc_ip.is_ipv4() {
            self.ipv4_mapping.find_external_ip(loc_ip)
        } else {
            self.ipv6_mapping.find_external_ip(loc_ip)
        }
    }
}
