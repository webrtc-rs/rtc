use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn mapper(candidate_type: CandidateType, ips: &[&str]) -> Result<Option<ExternalIpMapper>> {
    let ips: Vec<String> = ips.iter().map(|s| s.to_string()).collect();
    ExternalIpMapper::new(candidate_type, &ips)
}

#[test]
fn no_ips_means_no_mapper() {
    assert!(mapper(CandidateType::Host, &[]).unwrap().is_none());
}

#[test]
fn unspecified_type_defaults_to_host() {
    let m = mapper(CandidateType::Unspecified, &["1.2.3.4"])
        .unwrap()
        .unwrap();
    assert_eq!(m.candidate_type, CandidateType::Host);
}

#[test]
fn only_host_and_srflx_are_supported() {
    for candidate_type in [CandidateType::Relay, CandidateType::PeerReflexive] {
        assert_eq!(
            mapper(candidate_type, &["1.2.3.4"]).unwrap_err(),
            Error::ErrUnsupportedNat1to1IpCandidateType
        );
    }
}

#[test]
fn a_sole_ip_maps_every_local_ip_of_its_family() {
    let m = mapper(CandidateType::Host, &["1.2.3.4", "2001:db8::1"])
        .unwrap()
        .unwrap();
    assert_eq!(m.find_external_ip(ip("10.0.0.1")), Some(ip("1.2.3.4")));
    assert_eq!(m.find_external_ip(ip("192.168.0.2")), Some(ip("1.2.3.4")));
    assert_eq!(m.find_external_ip(ip("fe80::1")), Some(ip("2001:db8::1")));
}

#[test]
fn a_family_without_an_entry_is_unmapped() {
    let m = mapper(CandidateType::Host, &["1.2.3.4"]).unwrap().unwrap();
    assert_eq!(m.find_external_ip(ip("fe80::1")), None);
}

#[test]
fn explicit_pairs_map_only_their_local_ip() {
    let m = mapper(
        CandidateType::Host,
        &["1.2.3.4/10.0.0.1", "1.2.3.5/10.0.0.2"],
    )
    .unwrap()
    .unwrap();
    assert_eq!(m.find_external_ip(ip("10.0.0.1")), Some(ip("1.2.3.4")));
    assert_eq!(m.find_external_ip(ip("10.0.0.2")), Some(ip("1.2.3.5")));
    assert_eq!(m.find_external_ip(ip("10.0.0.3")), None);
}

#[test]
fn invalid_mappings_are_refused() {
    for ips in [
        &["not-an-ip"][..],
        &["1.2.3.4/not-an-ip"],
        &["1.2.3.4/10.0.0.1/10.0.0.2"],
        &["1.2.3.4", "1.2.3.5"],
        &["1.2.3.4", "1.2.3.5/10.0.0.1"],
        &["1.2.3.5/10.0.0.1", "1.2.3.4"],
        &["1.2.3.4/10.0.0.1", "1.2.3.5/10.0.0.1"],
        &["1.2.3.4/fe80::1"],
        &["2001:db8::1/10.0.0.1"],
    ] {
        assert_eq!(
            mapper(CandidateType::Host, ips).unwrap_err(),
            Error::ErrInvalidNat1to1IpMapping,
            "{ips:?}"
        );
    }
}
