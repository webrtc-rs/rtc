use std::str::FromStr;
use std::time::Instant;
use stun::message::*;
use stun::textattrs::Username;

use super::*;
use crate::attributes::{
    control::AttrControlling, priority::PriorityAttr, use_candidate::UseCandidateAttr,
};
use crate::candidate::candidate_host::*;
use crate::candidate::candidate_peer_reflexive::*;
use crate::candidate::candidate_relay::CandidateRelayConfig;
use crate::candidate::candidate_server_reflexive::*;
use crate::candidate::*;

/// Explicit provider for tests. The default-resolving STUN constructors were removed before 1.0,
/// so every `MessageIntegrity` now names its provider.
fn test_crypto_provider() -> std::sync::Arc<dyn crypto::RTCCryptoProvider> {
    crypto::default_provider().expect("a built-in crypto provider must be enabled for tests")
}

#[test]
fn test_pair_search() -> Result<()> {
    let config = Arc::new(AgentConfig::default());
    let mut a = Agent::new(Instant::now(), config, test_crypto_provider())?;

    assert!(
        a.candidate_pairs.is_empty(),
        "TestPairSearch is only a valid test if a.validPairs is empty on construction"
    );

    let cp = a.get_best_available_pair();
    assert!(cp.is_none(), "No Candidate pairs should exist");

    a.close(Instant::now())?;

    Ok(())
}

#[test]
fn test_pair_priority() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.1".to_owned(),
            port: 19216,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let host_local = host_config.new_candidate_host()?;
    a.local_candidates.push(host_local);

    let relay_config = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.4".to_owned(),
            port: 12340,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43210,
        ..Default::default()
    };

    let relay_remote = relay_config.new_candidate_relay()?;

    let srflx_config = CandidateServerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "10.10.10.2".to_owned(),
            port: 19218,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43212,
        ..Default::default()
    };

    let srflx_remote = srflx_config.new_candidate_server_reflexive()?;

    let prflx_config = CandidatePeerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "10.10.10.2".to_owned(),
            port: 19217,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43211,
        ..Default::default()
    };

    let prflx_remote = prflx_config.new_candidate_peer_reflexive()?;

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.5".to_owned(),
            port: 12350,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let host_remote = host_config.new_candidate_host()?;

    let remotes: Vec<Candidate> = vec![relay_remote, srflx_remote, prflx_remote, host_remote];
    for remote in remotes {
        a.remote_candidates.push(remote);
    }

    {
        let local = 0;
        for remote in 0..a.remote_candidates.len() {
            if a.find_pair(local, remote).is_none() {
                a.add_pair(local, remote);
            }

            if let Some(p) = a.find_pair(local, remote) {
                a.candidate_pairs[p].state = CandidatePairState::Succeeded;
            }

            if let Some(best_pair) = a.get_best_available_pair() {
                assert_eq!(
                    a.candidate_pairs[best_pair].to_string(),
                    CandidatePair::new(
                        local,
                        remote,
                        a.local_candidates[local].priority(),
                        a.remote_candidates[remote].priority(),
                        a.is_controlling,
                    )
                    .to_string(),
                    "Unexpected bestPair {best_pair} (expected remote: {remote})",
                );
            } else {
                panic!("expected Some, but got None");
            }
        }
    }

    a.close(Instant::now())?;
    Ok(())
}

fn pipe(
    default_config0: Option<AgentConfig>,
    default_config1: Option<AgentConfig>,
) -> Result<(Agent, Agent)> {
    let mut cfg0 = if let Some(cfg) = default_config0 {
        cfg
    } else {
        AgentConfig::default()
    };
    cfg0.urls = vec![];

    let a_agent = Agent::new(Instant::now(), Arc::new(cfg0), test_crypto_provider())?;

    let mut cfg1 = if let Some(cfg) = default_config1 {
        cfg
    } else {
        AgentConfig::default()
    };
    cfg1.urls = vec![];

    let b_agent = Agent::new(Instant::now(), Arc::new(cfg1), test_crypto_provider())?;

    Ok((a_agent, b_agent))
}

#[test]
fn test_on_selected_candidate_pair_change() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.1".to_owned(),
            port: 19216,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let host_local = host_config.new_candidate_host()?;
    a.add_local_candidate(host_local)?;

    let relay_config = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.4".to_owned(),
            port: 12340,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43210,
        ..Default::default()
    };
    let relay_remote = relay_config.new_candidate_relay()?;
    a.add_remote_candidate(relay_remote)?;

    // select the pair
    let (local, remote) = (0, 0);
    a.add_pair(local, remote);
    a.set_selected_pair(Instant::now(), Some(0));

    // ensure that the callback fired on setting the pair
    let mut is_selected_candidate_pair_change_event_fired = false;
    while let Some(event) = a.poll_event() {
        if let Event::SelectedCandidatePairChange(_, _) = event.event {
            is_selected_candidate_pair_change_event_fired = true;
        }
    }

    assert!(is_selected_candidate_pair_change_event_fired);

    a.close(Instant::now())?;
    Ok(())
}

#[test]
fn test_handle_peer_reflexive_udp_pflx_candidate() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };

    let local_candidate = host_config.new_candidate_host()?;
    let local = 0;
    let local_priority = local_candidate.priority();
    let local_network_type = local_candidate.network_type();
    a.add_local_candidate(local_candidate)?;

    let remote_addr = SocketAddr::from_str("172.17.0.3:999")?;

    let (username, local_pwd, tie_breaker) = {
        a.ufrag_pwd.remote_credentials = Some(Credentials {
            ufrag: "".to_string(),
            pwd: "".to_string(),
        });
        (
            a.ufrag_pwd.local_credentials.ufrag.to_owned() + ":",
            a.ufrag_pwd.local_credentials.pwd.clone(),
            a.tie_breaker,
        )
    };

    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(UseCandidateAttr::new()),
        Box::new(AttrControlling(tie_breaker)),
        Box::new(PriorityAttr(local_priority)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    {
        a.handle_inbound(Instant::now(), &mut msg, local, remote_addr)?;

        // length of remote candidate list must be one now
        assert_eq!(
            a.remote_candidates.len(),
            1,
            "failed to add a network type to the remote candidate list"
        );

        // length of remote candidate list for a network type must be 1
        if let Some(remote_index) = a.find_remote_candidate(remote_addr) {
            let c = &a.remote_candidates[remote_index];

            assert_eq!(
                c.candidate_type(),
                CandidateType::PeerReflexive,
                "candidate type must be prflx"
            );

            assert_eq!(c.address(), "172.17.0.3", "IP address mismatch");

            assert_eq!(c.port(), 999, "Port number mismatch");
        } else {
            assert!(
                false,
                "expected non-empty remote candidate for network type {}",
                local_network_type,
            );
        }
    }

    a.close(Instant::now())?;
    Ok(())
}

#[test]
fn test_handle_peer_reflexive_unknown_remote() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let mut tid = TransactionId::default();
    tid.0[..3].copy_from_slice("ABC".as_bytes());

    let remote_pwd = {
        a.pending_binding_requests = vec![BindingRequest {
            wire_len: 100,
            timestamp: Instant::now(),
            transaction_id: tid,
            destination: SocketAddr::from_str("0.0.0.0:0")?,
            is_use_candidate: false,
            for_nomination: false,
        }];
        a.ufrag_pwd.remote_credentials = Some(Credentials {
            ufrag: "".to_string(),
            pwd: "".to_string(),
        });
        "".to_string()
    };

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };

    let local = host_config.new_candidate_host()?;
    let local_index = 0;
    a.add_local_candidate(local)?;
    let remote_addr = SocketAddr::from_str("172.17.0.3:999")?;

    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_SUCCESS),
        Box::new(tid),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            remote_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    let result = a.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr);
    assert!(result.is_err());

    assert_eq!(
        a.remote_candidates.len(),
        0,
        "unknown remote was able to create a candidate"
    );

    a.close(Instant::now())?;
    Ok(())
}

/* TODO:
fn gather_and_exchange_candidates(a_agent: &mut Agent, b_agent: &mut Agent) -> Result<()> {
    let wg = WaitGroup::new();

    let w1 = Arc::new(Mutex::new(Some(wg.worker())));
    a_agent.on_candidate(Box::new(
        move |candidate: Option<Arc<dyn Candidate + Send + Sync>>| {
            let w3 = Arc::clone(&w1);
            Box::pin(async move {
                if candidate.is_none() {
                    let mut w = w3.lock().await;
                    w.take();
                }
            })
        },
    ));
    a_agent.gather_candidates()?;

    let w2 = Arc::new(Mutex::new(Some(wg.worker())));
    b_agent.on_candidate(Box::new(
        move |candidate: Option<Arc<dyn Candidate + Send + Sync>>| {
            let w3 = Arc::clone(&w2);
            Box::pin(async move {
                if candidate.is_none() {
                    let mut w = w3.lock().await;
                    w.take();
                }
            })
        },
    ));
    b_agent.gather_candidates()?;

    wg.wait().await;

    let candidates = a_agent.get_local_candidates().await?;
    for c in candidates {
        let c2: Arc<dyn Candidate + Send + Sync> =
            Arc::new(unmarshal_candidate(c.marshal().as_str())?);
        b_agent.add_remote_candidate(&c2)?;
    }

    let candidates = b_agent.get_local_candidates().await?;
    for c in candidates {
        let c2: Arc<dyn Candidate + Send + Sync> =
            Arc::new(unmarshal_candidate(c.marshal().as_str())?);
        a_agent.add_remote_candidate(&c2)?;
    }

    Ok(())
}

// Assert that Agent on startup sends message, and doesn't wait for connectivityTicker to fire
#[test]
fn test_connectivity_on_startup() -> Result<()> {
    let keepalive_interval = Some(Duration::from_secs(3600)); //time.Hour
    let check_interval = Duration::from_secs(3600); //time.Hour
    let cfg0 = AgentConfig {
        keepalive_interval,
        check_interval,
        ..Default::default()
    };

    let mut a_agent = Agent::new(Instant::now(), cfg0, test_crypto_provider())?;

    let cfg1 = AgentConfig {
        keepalive_interval,
        check_interval,
        ..Default::default()
    };

    let mut b_agent = Agent::new(Instant::now(), cfg1, test_crypto_provider())?;

    // Manual signaling
    let (a_ufrag, a_pwd) = a_agent.get_local_user_credentials();
    let (b_ufrag, b_pwd) = b_agent.get_local_user_credentials();

    gather_and_exchange_candidates(&mut a_agent, &mut b_agent)?;

    a_agent.on_connection_state_change(Box::new(move |s: ConnectionState| {
        let accepted_tx_clone = Arc::clone(&accepting_tx);
        Box::pin(async move {
            if s == ConnectionState::Checking {
                let mut tx = accepted_tx_clone.lock();
                tx.take();
            }
        })
    }));

    tokio::spawn(async move {
        let result = a_agent.accept(a_cancel_rx, b_ufrag, b_pwd);
        assert!(result.is_ok(), "agent accept expected OK");
        drop(accepted_tx);
    });

    let _ = accepting_rx.recv();

    let _ = b_agent.dial(b_cancel_rx, a_ufrag, a_pwd)?;

    // Ensure accepted
    let _ = accepted_rx.recv();

    Ok(())
}


#[test]
fn test_connectivity_lite() -> Result<()> {
    let stun_server_url = Url {
        scheme: SchemeType::Stun,
        host: "1.2.3.4".to_owned(),
        port: 3478,
        proto: ProtoType::Udp,
        ..Default::default()
    };

    let nat_type = nat::NatType {
        mapping_behavior: nat::EndpointDependencyType::EndpointIndependent,
        filtering_behavior: nat::EndpointDependencyType::EndpointIndependent,
        ..Default::default()
    };

    let v = build_vnet(nat_type, nat_type)?;

    let (a_notifier, mut a_connected) = on_connected();
    let (b_notifier, mut b_connected) = on_connected();

    let cfg0 = AgentConfig {
        urls: vec![stun_server_url],
        network_types: supported_network_types(),
        net: Some(Arc::clone(&v.net0)),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    a_agent.on_connection_state_change(a_notifier);

    let cfg1 = AgentConfig {
        urls: vec![],
        lite: true,
        candidate_types: vec![CandidateType::Host],
        network_types: supported_network_types(),
        net: Some(Arc::clone(&v.net1)),
        ..Default::default()
    };

    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);
    b_agent.on_connection_state_change(b_notifier);

    let _ = connect_with_vnet(&a_agent, &b_agent)?;

    // Ensure pair selected
    // Note: this assumes ConnectionStateConnected is thrown after selecting the final pair
    let _ = a_connected.recv();
    let _ = b_connected.recv();

    v.close()?;

    Ok(())
}

struct MockPacketConn;

#[async_trait]
impl Conn for MockPacketConn {
    fn connect(&self, _addr: SocketAddr) -> std::result::Result<(), util::Error> {
        Ok(())
    }

    fn recv(&self, _buf: &mut [u8]) -> std::result::Result<usize, util::Error> {
        Ok(0)
    }

    fn recv_from(&self, _buf: &mut [u8]) -> std::result::Result<(usize, SocketAddr), util::Error> {
        Ok((0, SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0)))
    }

    fn send(&self, _buf: &[u8]) -> std::result::Result<usize, util::Error> {
        Ok(0)
    }

    fn send_to(&self, _buf: &[u8], _target: SocketAddr) -> std::result::Result<usize, util::Error> {
        Ok(0)
    }

    fn local_addr(&self) -> std::result::Result<SocketAddr, util::Error> {
        Ok(SocketAddr::new(Ipv4Addr::new(0, 0, 0, 0).into(), 0))
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        None
    }

    fn close(&self) -> std::result::Result<(), util::Error> {
        Ok(())
    }
}

fn build_msg(c: MessageClass, username: String, key: String) -> Result<Message> {
    let mut msg = Message::new();
    msg.build(&[
        Box::new(MessageType::new(METHOD_BINDING, c)),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(key, test_crypto_provider().crypto())),
        Box::new(FINGERPRINT),
    ])?;
    Ok(msg)
}

#[test]
fn test_inbound_validity() -> Result<()> {
    /*env_logger::Builder::new()
    .format(|buf, record| {
        writeln!(
            buf,
            "{}:{} [{}] {} - {}",
            record.file().unwrap_or("unknown"),
            record.line().unwrap_or(0),
            record.level(),
            chrono::Local::now().format("%H:%M:%S.%6f"),
            record.args()
        )
    })
    .filter(None, LevelFilter::Trace)
    .init();*/

    let remote = SocketAddr::from_str("172.17.0.3:999")?;
    let local: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "192.168.0.2".to_owned(),
                port: 777,
                component: 1,
                conn: Some(Arc::new(MockPacketConn {})),
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?,
    );

    //"Invalid Binding requests should be discarded"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let local_pwd = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                ufrag_pwd.local_pwd.clone()
            };
            a.internal.handle_inbound(
                &mut build_msg(CLASS_REQUEST, "invalid".to_owned(), local_pwd)?,
                &local,
                remote,
            );
            {
                let remote_candidates = a.internal.remote_candidates.lock();
                assert_ne!(
                    remote_candidates.len(),
                    1,
                    "Binding with invalid Username was able to create prflx candidate"
                );
            }

            let username = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                format!("{}:{}", ufrag_pwd.local_ufrag, ufrag_pwd.remote_ufrag)
            };
            a.internal.handle_inbound(
                &mut build_msg(CLASS_REQUEST, username, "Invalid".to_owned())?,
                &local,
                remote,
            );
            {
                let remote_candidates = a.internal.remote_candidates.lock();
                assert_ne!(
                    remote_candidates.len(),
                    1,
                    "Binding with invalid MessageIntegrity was able to create prflx candidate"
                );
            }
        }

        a.close()?;
    }

    //"Invalid Binding success responses should be discarded"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let username = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                format!("{}:{}", ufrag_pwd.local_ufrag, ufrag_pwd.remote_ufrag)
            };
            a.internal.handle_inbound(
                &mut build_msg(CLASS_SUCCESS_RESPONSE, username, "Invalid".to_owned())?,
                &local,
                remote,
            );
            {
                let remote_candidates = a.internal.remote_candidates.lock();
                assert_ne!(
                    remote_candidates.len(),
                    1,
                    "Binding with invalid Username was able to create prflx candidate"
                );
            }
        }

        a.close()?;
    }

    //"Discard non-binding messages"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let username = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                format!("{}:{}", ufrag_pwd.local_ufrag, ufrag_pwd.remote_ufrag)
            };
            a.internal.handle_inbound(
                &mut build_msg(CLASS_ERROR_RESPONSE, username, "Invalid".to_owned())?,
                &local,
                remote,
            );
            let remote_candidates = a.internal.remote_candidates.lock();
            assert_ne!(
                remote_candidates.len(),
                1,
                "non-binding message was able to create prflxRemote"
            );
        }

        a.close()?;
    }

    //"Valid bind request"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let (username, local_pwd) = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                (
                    format!("{}:{}", ufrag_pwd.local_ufrag, ufrag_pwd.remote_ufrag),
                    ufrag_pwd.local_pwd.clone(),
                )
            };
            a.internal.handle_inbound(
                &mut build_msg(CLASS_REQUEST, username, local_pwd)?,
                &local,
                remote,
            );
            let remote_candidates = a.internal.remote_candidates.lock();
            assert_eq!(
                remote_candidates.len(),
                1,
                "Binding with valid values was unable to create prflx candidate"
            );
        }

        a.close()?;
    }

    //"Valid bind without fingerprint"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let (username, local_pwd) = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                (
                    format!("{}:{}", ufrag_pwd.local_ufrag, ufrag_pwd.remote_ufrag),
                    ufrag_pwd.local_pwd.clone(),
                )
            };

            let mut msg = Message::new();
            msg.build(&[
                Box::new(BINDING_REQUEST),
                Box::new(TransactionId::new()),
                Box::new(Username::new(ATTR_USERNAME, username)),
                Box::new(MessageIntegrity::new_short_term_integrity_with_provider(local_pwd, test_crypto_provider())),
            ])?;

            a.internal.handle_inbound(&mut msg, &local, remote);
            let remote_candidates = a.internal.remote_candidates.lock();
            assert_eq!(
                remote_candidates.len(),
                1,
                "Binding with valid values (but no fingerprint) was unable to create prflx candidate"
            );
        }

        a.close()?;
    }

    //"Success with invalid TransactionID"
    {
        let a = Agent::new(Instant::now(), AgentConfig::default())?;

        {
            let remote = SocketAddr::from_str("172.17.0.3:999")?;

            let mut t_id = TransactionId::default();
            t_id.0[..3].copy_from_slice(b"ABC");

            let remote_pwd = {
                let ufrag_pwd = a.internal.ufrag_pwd.lock();
                ufrag_pwd.remote_pwd.clone()
            };

            let mut msg = Message::new();
            msg.build(&[
                Box::new(BINDING_SUCCESS),
                Box::new(t_id),
                Box::new(MessageIntegrity::new_short_term_integrity_with_provider(remote_pwd, test_crypto_provider())),
                Box::new(FINGERPRINT),
            ])?;

            a.internal.handle_inbound(&mut msg, &local, remote);

            {
                let remote_candidates = a.internal.remote_candidates.lock();
                assert_eq!(
                    remote_candidates.len(),
                    0,
                    "unknown remote was able to create a candidate"
                );
            }
        }

        a.close()?;
    }

    Ok(())
}

#[test]
fn test_invalid_agent_starts() -> Result<()> {
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let (_cancel_tx1, cancel_rx1) = mpsc::channel(1);
    let result = a.dial(cancel_rx1, "".to_owned(), "bar".to_owned());
    assert!(result.is_err());
    if let Err(err) = result {
        assert_eq!(Error::ErrRemoteUfragEmpty, err);
    }

    let (_cancel_tx2, cancel_rx2) = mpsc::channel(1);
    let result = a.dial(cancel_rx2, "foo".to_owned(), "".to_owned());
    assert!(result.is_err());
    if let Err(err) = result {
        assert_eq!(Error::ErrRemotePwdEmpty, err);
    }

    let (cancel_tx3, cancel_rx3) = mpsc::channel(1);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100));
        drop(cancel_tx3);
    });

    let result = a.dial(cancel_rx3, "foo".to_owned(), "bar".to_owned());
    assert!(result.is_err());
    if let Err(err) = result {
        assert_eq!(Error::ErrCanceledByCaller, err);
    }

    let (_cancel_tx4, cancel_rx4) = mpsc::channel(1);
    let result = a.dial(cancel_rx4, "foo".to_owned(), "bar".to_owned());
    assert!(result.is_err());
    if let Err(err) = result {
        assert_eq!(Error::ErrMultipleStart, err);
    }

    a.close()?;

    Ok(())
}

//use std::io::Write;

// Assert that Agent emits Connecting/Connected/Disconnected/Failed/Closed messages
#[test]
fn test_connection_state_callback() -> Result<()> {
    /*env_logger::Builder::new()
    .format(|buf, record| {
        writeln!(
            buf,
            "{}:{} [{}] {} - {}",
            record.file().unwrap_or("unknown"),
            record.line().unwrap_or(0),
            record.level(),
            chrono::Local::now().format("%H:%M:%S.%6f"),
            record.args()
        )
    })
    .filter(None, LevelFilter::Trace)
    .init();*/

    let disconnected_duration = Duration::from_secs(1);
    let failed_duration = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(disconnected_duration),
        failed_timeout: Some(failed_duration),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };

    let cfg1 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(disconnected_duration),
        failed_timeout: Some(failed_duration),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let (is_checking_tx, mut is_checking_rx) = mpsc::channel::<()>(1);
    let (is_connected_tx, mut is_connected_rx) = mpsc::channel::<()>(1);
    let (is_disconnected_tx, mut is_disconnected_rx) = mpsc::channel::<()>(1);
    let (is_failed_tx, mut is_failed_rx) = mpsc::channel::<()>(1);
    let (is_closed_tx, mut is_closed_rx) = mpsc::channel::<()>(1);

    let is_checking_tx = Arc::new(Mutex::new(Some(is_checking_tx)));
    let is_connected_tx = Arc::new(Mutex::new(Some(is_connected_tx)));
    let is_disconnected_tx = Arc::new(Mutex::new(Some(is_disconnected_tx)));
    let is_failed_tx = Arc::new(Mutex::new(Some(is_failed_tx)));
    let is_closed_tx = Arc::new(Mutex::new(Some(is_closed_tx)));

    a_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let is_checking_tx_clone = Arc::clone(&is_checking_tx);
        let is_connected_tx_clone = Arc::clone(&is_connected_tx);
        let is_disconnected_tx_clone = Arc::clone(&is_disconnected_tx);
        let is_failed_tx_clone = Arc::clone(&is_failed_tx);
        let is_closed_tx_clone = Arc::clone(&is_closed_tx);
        Box::pin(async move {
            match c {
                ConnectionState::Checking => {
                    debug!("drop is_checking_tx");
                    let mut tx = is_checking_tx_clone.lock();
                    tx.take();
                }
                ConnectionState::Connected => {
                    debug!("drop is_connected_tx");
                    let mut tx = is_connected_tx_clone.lock();
                    tx.take();
                }
                ConnectionState::Disconnected => {
                    debug!("drop is_disconnected_tx");
                    let mut tx = is_disconnected_tx_clone.lock();
                    tx.take();
                }
                ConnectionState::Failed => {
                    debug!("drop is_failed_tx");
                    let mut tx = is_failed_tx_clone.lock();
                    tx.take();
                }
                ConnectionState::Closed => {
                    debug!("drop is_closed_tx");
                    let mut tx = is_closed_tx_clone.lock();
                    tx.take();
                }
                _ => {}
            };
        })
    }));

    connect_with_vnet(&a_agent, &b_agent)?;

    debug!("wait is_checking_tx");
    let _ = is_checking_rx.recv();
    debug!("wait is_connected_rx");
    let _ = is_connected_rx.recv();
    debug!("wait is_disconnected_rx");
    let _ = is_disconnected_rx.recv();
    debug!("wait is_failed_rx");
    let _ = is_failed_rx.recv();

    a_agent.close()?;
    b_agent.close()?;

    debug!("wait is_closed_rx");
    let _ = is_closed_rx.recv();

    Ok(())
}

#[test]
fn test_invalid_gather() -> Result<()> {
    //"Gather with no OnCandidate should error"
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    if let Err(err) = a.gather_candidates() {
        assert_eq!(
            Error::ErrNoOnCandidateHandler,
            err,
            "trickle GatherCandidates succeeded without OnCandidate"
        );
    }

    a.close()?;

    Ok(())
}

#[test]
fn test_candidate_pair_stats() -> Result<()> {
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let host_local: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "192.168.1.1".to_owned(),
                port: 19216,
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?,
    );

    let relay_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateRelayConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "1.2.3.4".to_owned(),
                port: 2340,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43210,
            ..Default::default()
        }
        .new_candidate_relay()?,
    );

    let srflx_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateServerReflexiveConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "10.10.10.2".to_owned(),
                port: 19218,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43212,
        }
        .new_candidate_server_reflexive()?,
    );

    let prflx_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidatePeerReflexiveConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "10.10.10.2".to_owned(),
                port: 19217,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43211,
        }
        .new_candidate_peer_reflexive()?,
    );

    let host_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "1.2.3.5".to_owned(),
                port: 12350,
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?,
    );

    for remote in &[
        Arc::clone(&relay_remote),
        Arc::clone(&srflx_remote),
        Arc::clone(&prflx_remote),
        Arc::clone(&host_remote),
    ] {
        let p = a.internal.find_pair(&host_local, remote);

        if p.is_none() {
            a.internal
                .add_pair(Arc::clone(&host_local), Arc::clone(remote));
        }
    }

    {
        if let Some(p) = a.internal.find_pair(&host_local, &prflx_remote) {
            p.state
                .store(CandidatePairState::Failed as u8, Ordering::SeqCst);
        }
    }

    let stats = a.get_candidate_pairs_stats();
    assert_eq!(stats.len(), 4, "expected 4 candidate pairs stats");

    let (mut relay_pair_stat, mut srflx_pair_stat, mut prflx_pair_stat, mut host_pair_stat) = (
        CandidatePairStats::default(),
        CandidatePairStats::default(),
        CandidatePairStats::default(),
        CandidatePairStats::default(),
    );

    for cps in stats {
        assert_eq!(
            cps.local_candidate_id,
            host_local.id(),
            "invalid local candidate id"
        );

        if cps.remote_candidate_id == relay_remote.id() {
            relay_pair_stat = cps;
        } else if cps.remote_candidate_id == srflx_remote.id() {
            srflx_pair_stat = cps;
        } else if cps.remote_candidate_id == prflx_remote.id() {
            prflx_pair_stat = cps;
        } else if cps.remote_candidate_id == host_remote.id() {
            host_pair_stat = cps;
        } else {
            panic!("invalid remote candidate ID");
        }
    }

    assert_eq!(
        relay_pair_stat.remote_candidate_id,
        relay_remote.id(),
        "missing host-relay pair stat"
    );
    assert_eq!(
        srflx_pair_stat.remote_candidate_id,
        srflx_remote.id(),
        "missing host-srflx pair stat"
    );
    assert_eq!(
        prflx_pair_stat.remote_candidate_id,
        prflx_remote.id(),
        "missing host-prflx pair stat"
    );
    assert_eq!(
        host_pair_stat.remote_candidate_id,
        host_remote.id(),
        "missing host-host pair stat"
    );
    assert_eq!(
        prflx_pair_stat.state,
        CandidatePairState::Failed,
        "expected host-prfflx pair to have state failed, it has state {} instead",
        prflx_pair_stat.state
    );

    a.close()?;

    Ok(())
}

#[test]
fn test_local_candidate_stats() -> Result<()> {
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let host_local: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "192.168.1.1".to_owned(),
                port: 19216,
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?,
    );

    let srflx_local: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateServerReflexiveConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "192.168.1.1".to_owned(),
                port: 19217,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43212,
        }
        .new_candidate_server_reflexive()?,
    );

    {
        let mut local_candidates = a.internal.local_candidates.lock();
        local_candidates.insert(
            NetworkType::Udp4,
            vec![Arc::clone(&host_local), Arc::clone(&srflx_local)],
        );
    }

    let local_stats = a.get_local_candidates_stats();
    assert_eq!(
        local_stats.len(),
        2,
        "expected 2 local candidates stats, got {} instead",
        local_stats.len()
    );

    let (mut host_local_stat, mut srflx_local_stat) =
        (CandidateStats::default(), CandidateStats::default());
    for stats in local_stats {
        let candidate = if stats.id == host_local.id() {
            host_local_stat = stats.clone();
            Arc::clone(&host_local)
        } else if stats.id == srflx_local.id() {
            srflx_local_stat = stats.clone();
            Arc::clone(&srflx_local)
        } else {
            panic!("invalid local candidate ID");
        };

        assert_eq!(
            stats.candidate_type,
            candidate.candidate_type(),
            "invalid stats CandidateType"
        );
        assert_eq!(
            stats.priority,
            candidate.priority(),
            "invalid stats CandidateType"
        );
        assert_eq!(stats.ip, candidate.address(), "invalid stats IP");
    }

    assert_eq!(
        host_local_stat.id,
        host_local.id(),
        "missing host local stat"
    );
    assert_eq!(
        srflx_local_stat.id,
        srflx_local.id(),
        "missing srflx local stat"
    );

    a.close()?;

    Ok(())
}

#[test]
fn test_remote_candidate_stats() -> Result<()> {
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let relay_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateRelayConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "1.2.3.4".to_owned(),
                port: 12340,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43210,
            ..Default::default()
        }
        .new_candidate_relay()?,
    );

    let srflx_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateServerReflexiveConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "10.10.10.2".to_owned(),
                port: 19218,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43212,
        }
        .new_candidate_server_reflexive()?,
    );

    let prflx_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidatePeerReflexiveConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "10.10.10.2".to_owned(),
                port: 19217,
                component: 1,
                ..Default::default()
            },
            rel_addr: "4.3.2.1".to_owned(),
            rel_port: 43211,
        }
        .new_candidate_peer_reflexive()?,
    );

    let host_remote: Arc<dyn Candidate + Send + Sync> = Arc::new(
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: "1.2.3.5".to_owned(),
                port: 12350,
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?,
    );

    {
        let mut remote_candidates = a.internal.remote_candidates.lock();
        remote_candidates.insert(
            NetworkType::Udp4,
            vec![
                Arc::clone(&relay_remote),
                Arc::clone(&srflx_remote),
                Arc::clone(&prflx_remote),
                Arc::clone(&host_remote),
            ],
        );
    }

    let remote_stats = a.get_remote_candidates_stats();
    assert_eq!(
        remote_stats.len(),
        4,
        "expected 4 remote candidates stats, got {} instead",
        remote_stats.len()
    );

    let (mut relay_remote_stat, mut srflx_remote_stat, mut prflx_remote_stat, mut host_remote_stat) = (
        CandidateStats::default(),
        CandidateStats::default(),
        CandidateStats::default(),
        CandidateStats::default(),
    );
    for stats in remote_stats {
        let candidate = if stats.id == relay_remote.id() {
            relay_remote_stat = stats.clone();
            Arc::clone(&relay_remote)
        } else if stats.id == srflx_remote.id() {
            srflx_remote_stat = stats.clone();
            Arc::clone(&srflx_remote)
        } else if stats.id == prflx_remote.id() {
            prflx_remote_stat = stats.clone();
            Arc::clone(&prflx_remote)
        } else if stats.id == host_remote.id() {
            host_remote_stat = stats.clone();
            Arc::clone(&host_remote)
        } else {
            panic!("invalid remote candidate ID");
        };

        assert_eq!(
            stats.candidate_type,
            candidate.candidate_type(),
            "invalid stats CandidateType"
        );
        assert_eq!(
            stats.priority,
            candidate.priority(),
            "invalid stats CandidateType"
        );
        assert_eq!(stats.ip, candidate.address(), "invalid stats IP");
    }

    assert_eq!(
        relay_remote_stat.id,
        relay_remote.id(),
        "missing relay remote stat"
    );
    assert_eq!(
        srflx_remote_stat.id,
        srflx_remote.id(),
        "missing srflx remote stat"
    );
    assert_eq!(
        prflx_remote_stat.id,
        prflx_remote.id(),
        "missing prflx remote stat"
    );
    assert_eq!(
        host_remote_stat.id,
        host_remote.id(),
        "missing host remote stat"
    );

    a.close()?;

    Ok(())
}

#[test]
fn test_binding_request_timeout() -> Result<()> {
    const EXPECTED_REMOVAL_COUNT: usize = 2;

    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let now = Instant::now();
    {
        {
            let mut pending_binding_requests = a.internal.pending_binding_requests.lock();
            pending_binding_requests.push(BindingRequest {
                timestamp: now, // valid
                ..Default::default()
            });
            pending_binding_requests.push(BindingRequest {
                timestamp: now.sub(Duration::from_millis(3900)), // valid
                ..Default::default()
            });
            pending_binding_requests.push(BindingRequest {
                timestamp: now.sub(Duration::from_millis(4100)), // invalid
                ..Default::default()
            });
            pending_binding_requests.push(BindingRequest {
                timestamp: now.sub(Duration::from_secs(75)), // invalid
                ..Default::default()
            });
        }

        a.internal.invalidate_pending_binding_requests(now);
        {
            let pending_binding_requests = a.internal.pending_binding_requests.lock();
            assert_eq!(pending_binding_requests.len(), EXPECTED_REMOVAL_COUNT, "Binding invalidation due to timeout did not remove the correct number of binding requests")
        }
    }

    a.close()?;

    Ok(())
}

// test_agent_credentials checks if local username fragments and passwords (if set) meet RFC standard
// and ensure it's backwards compatible with previous versions of the rtc/ice
#[test]
fn test_agent_credentials() -> Result<()> {
    // Agent should not require any of the usernames and password to be set
    // If set, they should follow the default 16/128 bits random number generator strategy

    let a = Agent::new(Instant::now(), AgentConfig::default())?;
    {
        let ufrag_pwd = a.internal.ufrag_pwd.lock();
        assert!(ufrag_pwd.local_ufrag.as_bytes().len() * 8 >= 24);
        assert!(ufrag_pwd.local_pwd.as_bytes().len() * 8 >= 128);
    }
    a.close()?;

    // Should honor RFC standards
    // Local values MUST be unguessable, with at least 128 bits of
    // random number generator output used to generate the password, and
    // at least 24 bits of output to generate the username fragment.

    if let Err(err) = Agent::new(Instant::now(), AgentConfig {
        local_ufrag: "xx".to_owned(),
        ..Default::default()
    }) {
        assert_eq!(Error::ErrLocalUfragInsufficientBits, err);
    } else {
        panic!("expected error, but got ok");
    }

    if let Err(err) = Agent::new(Instant::now(), AgentConfig {
        local_pwd: "xxxxxx".to_owned(),
        ..Default::default()
    }) {
        assert_eq!(Error::ErrLocalPwdInsufficientBits, err);
    } else {
        panic!("expected error, but got ok");
    }

    Ok(())
}

// Assert that Agent on Failure deletes all existing candidates
// User can then do an ICE Restart to bring agent back
#[test]
fn test_connection_state_failed_delete_all_candidates() -> Result<()> {
    let one_second = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };
    let cfg1 = AgentConfig {
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let (is_failed_tx, mut is_failed_rx) = mpsc::channel::<()>(1);
    let is_failed_tx = Arc::new(Mutex::new(Some(is_failed_tx)));
    a_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let is_failed_tx_clone = Arc::clone(&is_failed_tx);
        Box::pin(async move {
            if c == ConnectionState::Failed {
                let mut tx = is_failed_tx_clone.lock();
                tx.take();
            }
        })
    }));

    connect_with_vnet(&a_agent, &b_agent)?;
    let _ = is_failed_rx.recv();

    {
        {
            let remote_candidates = a_agent.internal.remote_candidates.lock();
            assert_eq!(remote_candidates.len(), 0);
        }
        {
            let local_candidates = a_agent.internal.local_candidates.lock();
            assert_eq!(local_candidates.len(), 0);
        }
    }

    a_agent.close()?;
    b_agent.close()?;

    Ok(())
}

// Assert that the ICE Agent can go directly from Connecting -> Failed on both sides
#[test]
fn test_connection_state_connecting_to_failed() -> Result<()> {
    let one_second = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };
    let cfg1 = AgentConfig {
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let is_failed = WaitGroup::new();
    let is_checking = WaitGroup::new();

    let connection_state_check = move |wf: Worker, wc: Worker| {
        let wf = Arc::new(Mutex::new(Some(wf)));
        let wc = Arc::new(Mutex::new(Some(wc)));
        let hdlr_fn: OnConnectionStateChangeHdlrFn = Box::new(move |c: ConnectionState| {
            let wf_clone = Arc::clone(&wf);
            let wc_clone = Arc::clone(&wc);
            Box::pin(async move {
                if c == ConnectionState::Failed {
                    let mut f = wf_clone.lock();
                    f.take();
                } else if c == ConnectionState::Checking {
                    let mut c = wc_clone.lock();
                    c.take();
                } else if c == ConnectionState::Connected || c == ConnectionState::Completed {
                    panic!("Unexpected ConnectionState: {c}");
                }
            })
        });
        hdlr_fn
    };

    let (wf1, wc1) = (is_failed.worker(), is_checking.worker());
    a_agent.on_connection_state_change(connection_state_check(wf1, wc1));

    let (wf2, wc2) = (is_failed.worker(), is_checking.worker());
    b_agent.on_connection_state_change(connection_state_check(wf2, wc2));

    let agent_a = Arc::clone(&a_agent);
    tokio::spawn(async move {
        let (_cancel_tx, cancel_rx) = mpsc::channel(1);
        let result = agent_a.accept(cancel_rx, "InvalidFrag".to_owned(), "InvalidPwd".to_owned());
        assert!(result.is_err());
    });

    let agent_b = Arc::clone(&b_agent);
    tokio::spawn(async move {
        let (_cancel_tx, cancel_rx) = mpsc::channel(1);
        let result = agent_b.dial(cancel_rx, "InvalidFrag".to_owned(), "InvalidPwd".to_owned());
        assert!(result.is_err());
    });

    is_checking.wait();
    is_failed.wait();

    a_agent.close()?;
    b_agent.close()?;

    Ok(())
}

#[test]
fn test_agent_restart_during_gather() -> Result<()> {
    //"Restart During Gather"

    let agent = Agent::new(Instant::now(), AgentConfig::default())?;

    agent
        .gathering_state
        .store(GatheringState::Gathering as u8, Ordering::SeqCst);

    if let Err(err) = agent.restart(Instant::now(), "".to_owned(), "".to_owned()) {
        assert_eq!(Error::ErrRestartWhenGathering, err);
    } else {
        panic!("expected error, but got ok");
    }

    agent.close()?;

    Ok(())
}

#[test]
fn test_agent_restart_when_closed() -> Result<()> {
    //"Restart When Closed"

    let agent = Agent::new(Instant::now(), AgentConfig::default())?;
    agent.close()?;

    if let Err(err) = agent.restart(Instant::now(), "".to_owned(), "".to_owned()) {
        assert_eq!(Error::ErrClosed, err);
    } else {
        panic!("expected error, but got ok");
    }

    Ok(())
}

#[test]
fn test_agent_restart_one_side() -> Result<()> {
    let one_second = Duration::from_secs(1);

    //"Restart One Side"
    let (_, _, agent_a, agent_b) = pipe(
        Some(AgentConfig {
            disconnected_timeout: Some(one_second),
            failed_timeout: Some(one_second),
            ..Default::default()
        }),
        Some(AgentConfig {
            disconnected_timeout: Some(one_second),
            failed_timeout: Some(one_second),
            ..Default::default()
        }),
    )?;

    let (cancel_tx, mut cancel_rx) = mpsc::channel::<()>(1);
    let cancel_tx = Arc::new(Mutex::new(Some(cancel_tx)));
    agent_b.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let cancel_tx_clone = Arc::clone(&cancel_tx);
        Box::pin(async move {
            if c == ConnectionState::Failed || c == ConnectionState::Disconnected {
                let mut tx = cancel_tx_clone.lock();
                tx.take();
            }
        })
    }));

    agent_a.restart(Instant::now(), "".to_owned(), "".to_owned())?;

    let _ = cancel_rx.recv();

    agent_a.close()?;
    agent_b.close()?;

    Ok(())
}

#[test]
fn test_agent_restart_both_side() -> Result<()> {
    let one_second = Duration::from_secs(1);
    //"Restart Both Sides"

    // Get all addresses of candidates concatenated
    let generate_candidate_address_strings =
        |res: Result<Vec<Arc<dyn Candidate + Send + Sync>>>| -> String {
            assert!(res.is_ok());

            let mut out = String::new();
            if let Ok(candidates) = res {
                for c in candidates {
                    out += c.address().as_str();
                    out += ":";
                    out += c.port().to_string().as_str();
                }
            }
            out
        };

    // Store the original candidates, confirm that after we reconnect we have new pairs
    let (_, _, agent_a, agent_b) = pipe(
        Some(AgentConfig {
            disconnected_timeout: Some(one_second),
            failed_timeout: Some(one_second),
            ..Default::default()
        }),
        Some(AgentConfig {
            disconnected_timeout: Some(one_second),
            failed_timeout: Some(one_second),
            ..Default::default()
        }),
    )?;

    let conn_afirst_candidates = generate_candidate_address_strings(agent_a.get_local_candidates());
    let conn_bfirst_candidates = generate_candidate_address_strings(agent_b.get_local_candidates());

    let (a_notifier, mut a_connected) = on_connected();
    agent_a.on_connection_state_change(a_notifier);

    let (b_notifier, mut b_connected) = on_connected();
    agent_b.on_connection_state_change(b_notifier);

    // Restart and Re-Signal
    agent_a.restart(Instant::now(), "".to_owned(), "".to_owned())?;
    agent_b.restart(Instant::now(), "".to_owned(), "".to_owned())?;

    // Exchange Candidates and Credentials
    let (ufrag, pwd) = agent_b.get_local_user_credentials();
    agent_a.set_remote_credentials(ufrag, pwd)?;

    let (ufrag, pwd) = agent_a.get_local_user_credentials();
    agent_b.set_remote_credentials(ufrag, pwd)?;

    gather_and_exchange_candidates(&agent_a, &agent_b)?;

    // Wait until both have gone back to connected
    let _ = a_connected.recv();
    let _ = b_connected.recv();

    // Assert that we have new candiates each time
    assert_ne!(
        conn_afirst_candidates,
        generate_candidate_address_strings(agent_a.get_local_candidates())
    );
    assert_ne!(
        conn_bfirst_candidates,
        generate_candidate_address_strings(agent_b.get_local_candidates())
    );

    agent_a.close()?;
    agent_b.close()?;

    Ok(())
}

#[test]
fn test_get_remote_credentials() -> Result<()> {
    let a = Agent::new(Instant::now(), AgentConfig::default())?;

    let (remote_ufrag, remote_pwd) = {
        let mut ufrag_pwd = a.internal.ufrag_pwd.lock();
        ufrag_pwd.remote_ufrag = "remoteUfrag".to_owned();
        ufrag_pwd.remote_pwd = "remotePwd".to_owned();
        (
            ufrag_pwd.remote_ufrag.to_owned(),
            ufrag_pwd.remote_pwd.to_owned(),
        )
    };

    let (actual_ufrag, actual_pwd) = a.get_remote_user_credentials();

    assert_eq!(actual_ufrag, remote_ufrag);
    assert_eq!(actual_pwd, remote_pwd);

    a.close()?;

    Ok(())
}

#[test]
fn test_close_in_connection_state_callback() -> Result<()> {
    let disconnected_duration = Duration::from_secs(1);
    let failed_duration = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(disconnected_duration),
        failed_timeout: Some(failed_duration),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(500),
        ..Default::default()
    };

    let cfg1 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(disconnected_duration),
        failed_timeout: Some(failed_duration),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(500),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let (is_closed_tx, mut is_closed_rx) = mpsc::channel::<()>(1);
    let (is_connected_tx, mut is_connected_rx) = mpsc::channel::<()>(1);
    let is_closed_tx = Arc::new(Mutex::new(Some(is_closed_tx)));
    let is_connected_tx = Arc::new(Mutex::new(Some(is_connected_tx)));
    a_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let is_closed_tx_clone = Arc::clone(&is_closed_tx);
        let is_connected_tx_clone = Arc::clone(&is_connected_tx);
        Box::pin(async move {
            if c == ConnectionState::Connected {
                let mut tx = is_connected_tx_clone.lock();
                tx.take();
            } else if c == ConnectionState::Closed {
                let mut tx = is_closed_tx_clone.lock();
                tx.take();
            }
        })
    }));

    connect_with_vnet(&a_agent, &b_agent)?;

    let _ = is_connected_rx.recv();
    a_agent.close()?;

    let _ = is_closed_rx.recv();
    b_agent.close()?;

    Ok(())
}

#[test]
fn test_run_task_in_connection_state_callback() -> Result<()> {
    let one_second = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(50),
        ..Default::default()
    };

    let cfg1 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(50),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let (is_complete_tx, mut is_complete_rx) = mpsc::channel::<()>(1);
    let is_complete_tx = Arc::new(Mutex::new(Some(is_complete_tx)));
    a_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let is_complete_tx_clone = Arc::clone(&is_complete_tx);
        Box::pin(async move {
            if c == ConnectionState::Connected {
                let mut tx = is_complete_tx_clone.lock();
                tx.take();
            }
        })
    }));

    connect_with_vnet(&a_agent, &b_agent)?;

    let _ = is_complete_rx.recv();
    let _ = a_agent.get_local_user_credentials();
    a_agent.restart(Instant::now(), "".to_owned(), "".to_owned())?;

    a_agent.close()?;
    b_agent.close()?;

    Ok(())
}

#[test]
fn test_run_task_in_selected_candidate_pair_change_callback() -> Result<()> {
    let one_second = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let cfg0 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(50),
        ..Default::default()
    };

    let cfg1 = AgentConfig {
        urls: vec![],
        network_types: supported_network_types(),
        disconnected_timeout: Some(one_second),
        failed_timeout: Some(one_second),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(50),
        ..Default::default()
    };

    let a_agent = Arc::new(Agent::new(Instant::now(), cfg0, test_crypto_provider())?);
    let b_agent = Arc::new(Agent::new(Instant::now(), cfg1, test_crypto_provider())?);

    let (is_tested_tx, mut is_tested_rx) = mpsc::channel::<()>(1);
    let is_tested_tx = Arc::new(Mutex::new(Some(is_tested_tx)));
    a_agent.on_selected_candidate_pair_change(Box::new(
        move |_: &Arc<dyn Candidate + Send + Sync>, _: &Arc<dyn Candidate + Send + Sync>| {
            let is_tested_tx_clone = Arc::clone(&is_tested_tx);
            Box::pin(async move {
                let mut tx = is_tested_tx_clone.lock();
                tx.take();
            })
        },
    ));

    let (is_complete_tx, mut is_complete_rx) = mpsc::channel::<()>(1);
    let is_complete_tx = Arc::new(Mutex::new(Some(is_complete_tx)));
    a_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let is_complete_tx_clone = Arc::clone(&is_complete_tx);
        Box::pin(async move {
            if c == ConnectionState::Connected {
                let mut tx = is_complete_tx_clone.lock();
                tx.take();
            }
        })
    }));

    connect_with_vnet(&a_agent, &b_agent)?;

    let _ = is_complete_rx.recv();
    let _ = is_tested_rx.recv();

    let _ = a_agent.get_local_user_credentials();

    a_agent.close()?;
    b_agent.close()?;

    Ok(())
}

// Assert that a Lite agent goes to disconnected and failed
#[test]
fn test_lite_lifecycle() -> Result<()> {
    let (a_notifier, mut a_connected_rx) = on_connected();

    let a_agent = Arc::new(Agent::new(Instant::now(), AgentConfig {
        network_types: supported_network_types(),
        ..Default::default()
    })?);

    a_agent.on_connection_state_change(a_notifier);

    let disconnected_duration = Duration::from_secs(1);
    let failed_duration = Duration::from_secs(1);
    let keepalive_interval = Duration::from_secs(0);

    let b_agent = Arc::new(Agent::new(Instant::now(), AgentConfig {
        lite: true,
        candidate_types: vec![CandidateType::Host],
        network_types: supported_network_types(),
        disconnected_timeout: Some(disconnected_duration),
        failed_timeout: Some(failed_duration),
        keepalive_interval: Some(keepalive_interval),
        check_interval: Duration::from_millis(500),
        ..Default::default()
    })?);

    let (b_connected_tx, mut b_connected_rx) = mpsc::channel::<()>(1);
    let (b_disconnected_tx, mut b_disconnected_rx) = mpsc::channel::<()>(1);
    let (b_failed_tx, mut b_failed_rx) = mpsc::channel::<()>(1);
    let b_connected_tx = Arc::new(Mutex::new(Some(b_connected_tx)));
    let b_disconnected_tx = Arc::new(Mutex::new(Some(b_disconnected_tx)));
    let b_failed_tx = Arc::new(Mutex::new(Some(b_failed_tx)));

    b_agent.on_connection_state_change(Box::new(move |c: ConnectionState| {
        let b_connected_tx_clone = Arc::clone(&b_connected_tx);
        let b_disconnected_tx_clone = Arc::clone(&b_disconnected_tx);
        let b_failed_tx_clone = Arc::clone(&b_failed_tx);

        Box::pin(async move {
            if c == ConnectionState::Connected {
                let mut tx = b_connected_tx_clone.lock();
                tx.take();
            } else if c == ConnectionState::Disconnected {
                let mut tx = b_disconnected_tx_clone.lock();
                tx.take();
            } else if c == ConnectionState::Failed {
                let mut tx = b_failed_tx_clone.lock();
                tx.take();
            }
        })
    }));

    connect_with_vnet(&b_agent, &a_agent)?;

    let _ = a_connected_rx.recv();
    let _ = b_connected_rx.recv();
    a_agent.close()?;

    let _ = b_disconnected_rx.recv();
    let _ = b_failed_rx.recv();

    b_agent.close()?;

    Ok(())
}
*/

#[test]
fn test_zero_failed_timeout_keeps_checking_agent_recoverable() -> Result<()> {
    let base = Instant::now();
    let mut agent = Agent::new(
        base,
        Arc::new(AgentConfig {
            disconnected_timeout: Some(Duration::from_secs(5)),
            failed_timeout: Some(Duration::ZERO),
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;

    agent.connection_state = ConnectionState::Checking;
    agent.last_connection_state = ConnectionState::Checking;
    agent.checking_duration = base;
    agent.contact(base + Duration::from_secs(3600));

    assert_eq!(
        agent.connection_state,
        ConnectionState::Checking,
        "a zero failed timeout is documented to disable the terminal transition"
    );
    Ok(())
}

/// Test role conflict when both agents are controlling
/// RFC 8445 Section 7.3.1.1 - Agent with smaller tiebreaker should switch to controlled
#[test]
fn test_role_conflict_both_controlling_smaller_tiebreaker_switches() -> Result<()> {
    // Create agent with controlling role
    let mut config = AgentConfig::default();
    config.role = Role::Controlling;
    let mut agent = Agent::new(Instant::now(), Arc::new(config), test_crypto_provider())?;

    // Set a specific tiebreaker value
    agent.tie_breaker = 100;

    // Add local candidate
    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let local_candidate = host_config.new_candidate_host()?;
    let local_index = 0;
    agent.add_local_candidate(local_candidate)?;

    // Add remote candidate
    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let remote_candidate = remote_host_config.new_candidate_host()?;
    agent.add_remote_candidate(remote_candidate)?;

    // Set remote credentials
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = agent.ufrag_pwd.local_credentials.pwd.clone();

    // Create STUN binding request from remote agent (also controlling, with larger tiebreaker)
    let remote_tiebreaker = 200; // Larger than ours (100)
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlling(remote_tiebreaker)), // Remote is also controlling
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    // Agent should be controlling before handling the message
    assert!(
        agent.is_controlling,
        "Agent should be controlling before role conflict"
    );

    // Store initial pair count and priorities
    let initial_pair_count = agent.candidate_pairs.len();
    let initial_priorities: Vec<u64> = agent.candidate_pairs.iter().map(|p| p.priority()).collect();

    // Handle the inbound message - should detect role conflict
    let result = agent.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr);

    // The message should be processed (role conflict handling doesn't stop processing)
    // It may return an error for other reasons, but not for role conflict itself
    let _ = result; // We don't care about the exact error, just that role switching happened

    // Agent should have switched to controlled (because our tiebreaker 100 < 200)
    assert!(
        !agent.is_controlling,
        "Agent should have switched to controlled role (smaller tiebreaker)"
    );

    // Verify that candidate pair priorities were recomputed
    if !agent.candidate_pairs.is_empty() {
        // Check that ice_role_controlling was updated in pairs
        for pair in &agent.candidate_pairs {
            assert!(
                !pair.ice_role_controlling,
                "Candidate pair should have controlling role set to false"
            );
        }

        // Priorities should change when role changes (unless there were no pairs initially)
        if initial_pair_count > 0 && initial_priorities.len() > 0 {
            // At least verify the role was updated in pairs
            assert_eq!(
                agent.candidate_pairs.len(),
                initial_pair_count,
                "Number of pairs should remain the same"
            );
        }
    }

    // Verify nominated pair was cleared
    assert!(
        agent.nominated_pair.is_none(),
        "Nominated pair should be cleared after role switch"
    );

    agent.close(Instant::now())?;
    Ok(())
}

/// Test role conflict when both agents are controlling
/// RFC 8445 Section 7.3.1.1 - Agent with larger tiebreaker should keep controlling role
#[test]
fn test_role_conflict_both_controlling_larger_tiebreaker_stays() -> Result<()> {
    // Create agent with controlling role
    let mut config = AgentConfig::default();
    config.role = Role::Controlling;
    let mut agent = Agent::new(Instant::now(), Arc::new(config), test_crypto_provider())?;

    // Set a larger tiebreaker value
    agent.tie_breaker = 500;

    // Add local candidate
    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let local_candidate = host_config.new_candidate_host()?;
    let local_index = 0;
    agent.add_local_candidate(local_candidate)?;

    // Add remote candidate
    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let remote_candidate = remote_host_config.new_candidate_host()?;
    agent.add_remote_candidate(remote_candidate)?;

    // Set remote credentials
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = agent.ufrag_pwd.local_credentials.pwd.clone();

    // Create STUN binding request from remote agent (also controlling, with smaller tiebreaker)
    let remote_tiebreaker = 100; // Smaller than ours (500)
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlling(remote_tiebreaker)), // Remote is also controlling
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    // Agent should be controlling before handling the message
    assert!(
        agent.is_controlling,
        "Agent should be controlling before role conflict"
    );

    // Handle the inbound message - should detect role conflict but NOT switch
    let _ = agent.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr);

    // Agent should remain controlling (because our tiebreaker 500 > 100)
    assert!(
        agent.is_controlling,
        "Agent should remain controlling (larger tiebreaker)"
    );

    // Verify candidate pairs still have controlling role
    for pair in &agent.candidate_pairs {
        assert!(
            pair.ice_role_controlling,
            "Candidate pair should still have controlling role set to true"
        );
    }

    agent.close(Instant::now())?;
    Ok(())
}

/// A controlling agent must answer a Binding request that carries USE-CANDIDATE but no
/// ICE-CONTROLLING, and ignore the USE-CANDIDATE (RFC 8445 7.3.1.5). Peers that always act as
/// controlling send checks in this shape.
#[test]
fn test_controlling_agent_answers_use_candidate_without_ice_controlling() -> Result<()> {
    let config = AgentConfig {
        role: Role::Controlling,
        ..Default::default()
    };
    let mut agent = Agent::new(Instant::now(), Arc::new(config), test_crypto_provider())?;

    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    agent.add_local_candidate(host_config.new_candidate_host()?)?;
    let local_index = 0;

    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    agent.add_remote_candidate(remote_host_config.new_candidate_host()?)?;

    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = agent.ufrag_pwd.local_credentials.pwd.clone();

    // USE-CANDIDATE without ICE-CONTROLLING.
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(UseCandidateAttr::new()),
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;
    let request_id = msg.transaction_id;

    agent.write_outs.clear();
    agent.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr)?;

    let transmit = agent
        .poll_write()
        .expect("controlling agent must answer the check");
    let mut response = Message::new();
    response.unmarshal_binary(&transmit.message)?;
    assert_eq!(response.typ, BINDING_SUCCESS);
    assert_eq!(response.transaction_id, request_id);

    // USE-CANDIDATE is ignored: no role switch and no nomination.
    assert!(agent.is_controlling);
    assert!(agent.nominated_pair.is_none());
    assert!(agent.get_selected_pair().is_none());

    agent.close(Instant::now())?;
    Ok(())
}

/// Test role conflict when both agents are controlled
/// RFC 8445 Section 7.3.1.1 - Agent with larger tiebreaker should switch to controlling
#[test]
fn test_role_conflict_both_controlled_larger_tiebreaker_switches() -> Result<()> {
    use crate::attributes::control::AttrControlled;

    // Create agent with controlled role
    let mut config = AgentConfig::default();
    config.role = Role::Controlled; // Controlled
    let mut agent = Agent::new(Instant::now(), Arc::new(config), test_crypto_provider())?;

    // Set a larger tiebreaker value
    agent.tie_breaker = 500;

    // Add local candidate
    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let local_candidate = host_config.new_candidate_host()?;
    let local_index = 0;
    agent.add_local_candidate(local_candidate)?;

    // Add remote candidate
    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let remote_candidate = remote_host_config.new_candidate_host()?;
    agent.add_remote_candidate(remote_candidate)?;

    // Set remote credentials
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = agent.ufrag_pwd.local_credentials.pwd.clone();

    // Create STUN binding request from remote agent (also controlled, with smaller tiebreaker)
    let remote_tiebreaker = 100; // Smaller than ours (500)
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlled(remote_tiebreaker)), // Remote is also controlled
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    // Agent should be controlled before handling the message
    assert!(
        !agent.is_controlling,
        "Agent should be controlled before role conflict"
    );

    // Handle the inbound message - should detect role conflict
    let _ = agent.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr);

    // Agent should have switched to controlling (because our tiebreaker 500 > 100)
    assert!(
        agent.is_controlling,
        "Agent should have switched to controlling role (larger tiebreaker)"
    );

    // Verify that candidate pair priorities were recomputed
    for pair in &agent.candidate_pairs {
        assert!(
            pair.ice_role_controlling,
            "Candidate pair should have controlling role set to true"
        );
    }

    // Verify nominated pair was cleared
    assert!(
        agent.nominated_pair.is_none(),
        "Nominated pair should be cleared after role switch"
    );

    agent.close(Instant::now())?;
    Ok(())
}

/// Test role conflict when both agents are controlled
/// RFC 8445 Section 7.3.1.1 - Agent with smaller tiebreaker should stay controlled
#[test]
fn test_role_conflict_both_controlled_smaller_tiebreaker_stays() -> Result<()> {
    use crate::attributes::control::AttrControlled;

    // Create agent with controlled role
    let mut config = AgentConfig::default();
    config.role = Role::Controlled; // Controlled
    let mut agent = Agent::new(Instant::now(), Arc::new(config), test_crypto_provider())?;

    // Set a smaller tiebreaker value
    agent.tie_breaker = 100;

    // Add local candidate
    let host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let local_candidate = host_config.new_candidate_host()?;
    let local_index = 0;
    agent.add_local_candidate(local_candidate)?;

    // Add remote candidate
    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_host_config = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    let remote_candidate = remote_host_config.new_candidate_host()?;
    agent.add_remote_candidate(remote_candidate)?;

    // Set remote credentials
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = agent.ufrag_pwd.local_credentials.pwd.clone();

    // Create STUN binding request from remote agent (also controlled, with larger tiebreaker)
    let remote_tiebreaker = 500; // Larger than ours (100)
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlled(remote_tiebreaker)), // Remote is also controlled
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    // Agent should be controlled before handling the message
    assert!(
        !agent.is_controlling,
        "Agent should be controlled before role conflict"
    );

    // Handle the inbound message - should detect role conflict but NOT switch
    let _ = agent.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr);

    // Agent should remain controlled (because our tiebreaker 100 < 500)
    assert!(
        !agent.is_controlling,
        "Agent should remain controlled (smaller tiebreaker)"
    );

    // Verify candidate pairs still have controlled role
    for pair in &agent.candidate_pairs {
        assert!(
            !pair.ice_role_controlling,
            "Candidate pair should still have controlling role set to false"
        );
    }

    agent.close(Instant::now())?;
    Ok(())
}

#[test]
fn test_candidate_type_filtering() -> Result<()> {
    // Create an agent with only Relay candidate type allowed (simulates RTCIceTransportPolicy::Relay)
    let config = Arc::new(AgentConfig {
        candidate_types: vec![CandidateType::Relay],
        ..Default::default()
    });
    let mut agent = Agent::new(Instant::now(), config, test_crypto_provider())?;

    // Host local candidate should be rejected
    let host_local = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.1".to_owned(),
            port: 5000,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    assert!(
        !agent.add_local_candidate(host_local)?,
        "Host local candidate should be filtered out"
    );

    // Remote candidates of any type should still be accepted (relay policy only filters local)
    let host_remote = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.3".to_owned(),
            port: 5003,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    assert!(
        agent.add_remote_candidate(host_remote)?,
        "Remote candidates should be accepted regardless of candidate_types"
    );

    // Relay local candidate should be accepted
    let relay_local = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.4".to_owned(),
            port: 5004,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 5005,
        ..Default::default()
    }
    .new_candidate_relay()?;
    assert!(
        agent.add_local_candidate(relay_local)?,
        "Relay local candidate should be accepted"
    );

    assert_eq!(
        agent.local_candidates.len(),
        1,
        "Only the relay candidate should be stored"
    );
    assert_eq!(
        agent.remote_candidates.len(),
        1,
        "Remote host candidate should be stored"
    );

    agent.close(Instant::now())?;
    Ok(())
}

// Verify that check_keepalive sends a STUN ping even when media traffic has
// recently updated the candidate timestamps (RFC 7675).
#[test]
fn test_keepalive_sent_during_media_flow() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    // Set up a selected pair
    let host_local = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.1".to_owned(),
            port: 19216,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(host_local)?;

    let relay_remote = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.4".to_owned(),
            port: 12340,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43210,
        ..Default::default()
    }
    .new_candidate_relay()?;
    a.add_remote_candidate(relay_remote)?;

    a.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remoteufrag".to_string(),
        pwd: "remotepwd".to_string(),
    });
    a.is_controlling = true;

    a.add_pair(0, 0);
    a.set_selected_pair(Instant::now(), Some(0));

    // Simulate recent media activity on both candidates
    a.local_candidates[0].seen(Instant::now(), true);
    a.remote_candidates[0].seen(Instant::now(), false);

    // Virtual time: the agent is told the instant, so nothing here sleeps or samples a clock.
    let base = Instant::now();
    let keepalive_interval = a.keepalive_interval;

    // Pretend the last consent ping was long ago such that the interval has elapsed
    a.last_consent_sent = base - Duration::from_secs(10);

    // Drain any events/writes from setup
    a.write_outs.clear();

    // First call should send a consent ping immediately
    a.check_keepalive(base);
    assert!(
        !a.write_outs.is_empty(),
        "check_keepalive must send a STUN ping even when media timestamps are fresh"
    );

    // Drain and call again at the *same* instant; the interval has not elapsed, so no second ping.
    // Before clock injection this relied on the wall clock not advancing between two calls.
    a.write_outs.clear();
    a.check_keepalive(base);
    assert!(
        a.write_outs.is_empty(),
        "check_keepalive must not send again before keepalive_interval elapses"
    );

    // Advance virtual time past the interval: the next ping goes out, instantly and reproducibly.
    a.check_keepalive(base + keepalive_interval + Duration::from_millis(1));
    assert!(
        !a.write_outs.is_empty(),
        "check_keepalive must send again once keepalive_interval has elapsed"
    );

    a.close(Instant::now())?;
    Ok(())
}

#[test]
fn test_pair_network_type_mismatch() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    // UDP: IPv4 local should not pair with IPv6 remote.
    let local_v4 = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.1".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(local_v4)?;

    let remote_v6 = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "2001:db8::1".to_owned(),
            port: 8888,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote_v6)?;

    assert!(
        a.candidate_pairs.is_empty(),
        "IPv4 local and IPv6 remote candidates should not be paired"
    );

    // UDP: matching IPv4 should pair.
    let remote_v4 = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.1.2".to_owned(),
            port: 8888,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote_v4)?;

    assert_eq!(
        a.candidate_pairs.len(),
        1,
        "IPv4 local and IPv4 remote candidates should form exactly one pair"
    );

    // TCP: IPv4 active local should not pair with IPv6 passive remote.
    let local_tcp4_active = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "tcp".to_owned(),
            address: "192.168.1.3".to_owned(),
            port: 7778,
            component: 1,
            ..Default::default()
        },
        tcp_type: TcpType::Active,
    }
    .new_candidate_host()?;
    a.add_local_candidate(local_tcp4_active)?;

    let remote_tcp6_passive = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "tcp".to_owned(),
            address: "2001:db8::2".to_owned(),
            port: 8889,
            component: 1,
            ..Default::default()
        },
        tcp_type: TcpType::Passive,
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote_tcp6_passive)?;

    assert_eq!(
        a.candidate_pairs.len(),
        1,
        "TCP4 active local and TCP6 passive remote should not create an additional pair"
    );

    // TCP: matching IPv4 active/passive should pair.
    let remote_tcp4_passive = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "tcp".to_owned(),
            address: "192.168.1.4".to_owned(),
            port: 8890,
            component: 1,
            ..Default::default()
        },
        tcp_type: TcpType::Passive,
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote_tcp4_passive)?;

    assert_eq!(
        a.candidate_pairs.len(),
        2,
        "TCP4 active local and TCP4 passive remote should form exactly one pair"
    );

    a.close(Instant::now())?;
    Ok(())
}

// Regression test for https://github.com/webrtc-rs/rtc/issues/88 (Issue 1).
//
// When the agent transitions to `Failed` it calls `delete_all_candidates`, which
// empties `local_candidates`/`remote_candidates`. Previously the candidate pairs -
// and the `selected_pair`/`nominated_pair` indices into them - were left behind, so
// they referenced candidates that no longer existed. Any later access through a pair,
// e.g. `get_best_available_candidate_pair`, then indexed out of bounds and panicked:
//
//     thread '...' panicked at 'index out of bounds: the len is 0 but the index is 0'
#[test]
fn test_transition_to_failed_clears_stale_candidate_pairs() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let local = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(local)?;

    let remote = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote)?;

    // A single local/remote pair now exists; mark it selected and nominated so that
    // both index-into-pairs fields are populated.
    assert_eq!(a.candidate_pairs.len(), 1);
    a.set_selected_pair(Instant::now(), Some(0));
    a.nominated_pair = Some(0);

    // Transition to Failed: this deletes all candidates.
    a.update_connection_state(Instant::now(), ConnectionState::Failed);

    // The pairs and the indices into them must be gone, otherwise they dangle.
    assert!(
        a.candidate_pairs.is_empty(),
        "candidate pairs must be cleared when candidates are deleted"
    );
    assert!(a.selected_pair.is_none(), "selected_pair must be reset");
    assert!(a.nominated_pair.is_none(), "nominated_pair must be reset");
    assert!(a.local_candidates.is_empty());
    assert!(a.remote_candidates.is_empty());

    // Before the fix these accessors dereferenced stale pair indices into the emptied
    // candidate vectors and panicked; now they must simply return `None`.
    assert!(a.get_selected_candidate_pair().is_none());
    assert!(a.get_best_available_candidate_pair().is_none());

    a.close(Instant::now())?;
    Ok(())
}

// Regression test for https://github.com/webrtc-rs/rtc/issues/88 (Issue 2).
//
// Handling an inbound binding request from an unknown address adds a peer-reflexive
// remote candidate. Previously `add_remote_candidate` ran the connectivity check
// inline, which could advance the state to `Failed` and clear `remote_candidates`
// mid-call. The caller then computed `remote_candidates.len() - 1` on an empty vector
// and panicked ('attempt to subtract with overflow' in debug builds). Deferring the
// check to `handle_timeout` keeps candidate mutation free of surprising re-entrant
// state changes.
#[test]
fn test_handle_inbound_request_defers_failing_connectivity_check() -> Result<()> {
    use sansio::Protocol as _;

    let cfg = AgentConfig {
        disconnected_timeout: Some(Duration::from_secs(1)),
        failed_timeout: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let mut a = Agent::new(Instant::now(), Arc::new(cfg), test_crypto_provider())?;

    let local_candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let local_index = 0;
    let local_priority = local_candidate.priority();
    a.add_local_candidate(local_candidate)?;

    a.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "".to_string(),
        pwd: "".to_string(),
    });
    let username = a.ufrag_pwd.local_credentials.ufrag.clone() + ":";
    let local_pwd = a.ufrag_pwd.local_credentials.pwd.clone();
    let tie_breaker = a.tie_breaker;

    // Put the agent in a state where running a connectivity check now would time out
    // and transition to `Failed` (which deletes all candidates).
    a.connection_state = ConnectionState::Checking;
    a.last_connection_state = ConnectionState::Checking;
    a.checking_duration = Instant::now()
        .checked_sub(Duration::from_secs(3600))
        .unwrap_or(a.start_time);

    let remote_addr = SocketAddr::from_str("172.17.0.3:999")?;
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(UseCandidateAttr::new()),
        Box::new(AttrControlling(tie_breaker)),
        Box::new(PriorityAttr(local_priority)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    // Before the fix this call panicked while adding the peer-reflexive candidate.
    a.handle_inbound(Instant::now(), &mut msg, local_index, remote_addr)?;

    // The candidate was added and no re-entrant state change happened during the call.
    assert_eq!(
        a.remote_candidates.len(),
        1,
        "peer-reflexive remote candidate should have been added"
    );
    assert_eq!(
        a.connection_state,
        ConnectionState::Checking,
        "connection state must not change while handling the inbound request"
    );
    assert!(
        a.force_candidate_contact,
        "a connectivity check should have been deferred to the timeout handler"
    );

    // The deferred check now runs via the timeout handler, fails, and cleans up fully.
    a.handle_timeout(Instant::now())?;
    assert_eq!(a.connection_state, ConnectionState::Failed);
    assert!(a.candidate_pairs.is_empty());
    assert!(a.local_candidates.is_empty());
    assert!(a.remote_candidates.is_empty());
    assert!(a.selected_pair.is_none());
    assert!(a.nominated_pair.is_none());

    a.close(Instant::now())?;
    Ok(())
}

// Safari (and Chrome) expose ICE host candidates behind an mDNS "<uuid>.local"
// hostname by default. A QueryOnly agent (the default) must RESOLVE such a
// candidate -- i.e. issue an mDNS query, which surfaces as an outbound packet to
// MDNS_PORT -- whereas a Disabled agent silently drops it. This guards the
// behavioral consequence of defaulting the SettingEngine mDNS mode to QueryOnly.
//
// `add_remote_candidate` takes no instant, so it only *schedules* the query; the
// packet is stamped and emitted by the next `handle_timeout`, which does have one.
// `poll_timeout` reports an already-due deadline so the driver comes back at once.
#[test]
fn test_query_only_agent_queries_mdns_remote_candidate() -> Result<()> {
    // A .local host candidate in Safari's exact format.
    let cand_line =
        "1114572465 1 udp 2113939711 61b445d2-6503-41ac-96ce-ee3edac00e9f.local 61163 typ host";

    let base = Instant::now();

    // QueryOnly: adding the candidate issues an mDNS query (not a drop).
    let mut agent = Agent::new(
        base,
        Arc::new(AgentConfig {
            multicast_dns_mode: crate::mdns::MulticastDnsMode::QueryOnly,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    let added = agent.add_remote_candidate(unmarshal_candidate(cand_line)?)?;
    assert!(
        !added,
        "an mDNS candidate is not immediately usable; resolution is async"
    );
    let deadline = agent
        .poll_timeout()
        .expect("a scheduled mDNS query must ask the driver for a timeout");
    assert!(
        deadline <= base,
        "the scheduled query is already due, so the driver runs it immediately"
    );
    agent.handle_timeout(deadline)?;
    let pkt = agent
        .poll_write()
        .expect("QueryOnly must emit an mDNS query for a .local remote candidate");
    assert_eq!(
        pkt.transport.peer_addr.port(),
        mdns::MDNS_PORT,
        "the emitted packet must be an mDNS query"
    );
    assert_eq!(
        pkt.now, deadline,
        "the query is stamped with the instant the driver supplied, not an ambient one"
    );

    // Disabled: the same candidate is silently dropped -- no mDNS query.
    let mut agent = Agent::new(
        base,
        Arc::new(AgentConfig {
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    agent.add_remote_candidate(unmarshal_candidate(cand_line)?)?;
    assert!(
        agent.poll_write().is_none(),
        "Disabled must not emit an mDNS query for a .local remote candidate"
    );

    Ok(())
}

/// A terminal ICE agent must not keep advertising its last connectivity-check deadline.
///
/// `contact` intentionally returns without updating `last_checking_time` after the agent fails.
/// If `poll_timeout` continues to derive a deadline from that value, every call after failure
/// returns the same instant in the past and a Sans-I/O driver can spin indefinitely.
#[test]
fn test_failed_agent_stops_and_restart_resumes_connectivity_check_timer() -> Result<()> {
    let base = Instant::now();
    let mut agent = Agent::new(
        base,
        Arc::new(AgentConfig {
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;

    agent.start_connectivity_checks(
        base,
        Role::Controlling,
        "remote-ufrag".to_owned(),
        "remote-password".to_owned(),
    )?;
    agent.update_connection_state(base + Duration::from_secs(190), ConnectionState::Failed);

    assert_eq!(
        agent.poll_timeout(),
        None,
        "a failed agent has no more connectivity checks to schedule"
    );
    agent.handle_timeout(base + Duration::from_secs(191))?;
    assert_eq!(
        agent.poll_timeout(),
        None,
        "handling time after failure must not recreate the stale deadline"
    );

    let restart_time = base + Duration::from_secs(200);
    agent.apply_restart(restart_time, true)?;
    agent.start_connectivity_checks(
        restart_time,
        Role::Controlling,
        "new-remote-ufrag".to_owned(),
        "new-remote-password".to_owned(),
    )?;

    assert!(
        agent.poll_timeout().is_some(),
        "an ICE restart must resume connectivity-check scheduling"
    );

    agent.close(Instant::now())?;
    assert_eq!(
        agent.poll_timeout(),
        None,
        "a closed agent has no more connectivity checks to schedule"
    );

    Ok(())
}

/// Regression test: connectivity checks for a server-reflexive local candidate
/// must be tagged with the candidate's base (the bound host socket), not the
/// NAT-mapped srflx address (RFC 8445 §6.1.2). Drivers that route outbound
/// transmits by `transport.local_addr` otherwise have no socket to send from
/// and drop the packet.
#[test]
fn test_send_stun_from_srflx_uses_base_addr() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let srflx_local = CandidateServerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "10.79.12.1".to_owned(), // NAT mapping; no local socket here
            port: 60823,
            component: 1,
            ..Default::default()
        },
        rel_addr: "192.168.0.2".to_owned(), // base: bound host socket
        rel_port: 5000,
        ..Default::default()
    }
    .new_candidate_server_reflexive()?;
    a.add_local_candidate(srflx_local)?;

    let host_remote = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "10.79.11.1".to_owned(),
            port: 37983,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(host_remote)?;

    a.write_outs.clear();

    let msg = Message::new();
    a.send_stun(Instant::now(), &msg, 0, 0);

    let transmit = a.poll_write().expect("send_stun must emit");
    assert_eq!(
        transmit.transport.local_addr,
        "192.168.0.2:5000".parse().unwrap(),
        "srflx checks must be sent from the candidate's base, not the mapped address"
    );
    assert_eq!(
        transmit.transport.peer_addr,
        "10.79.11.1:37983".parse().unwrap()
    );

    a.close(Instant::now())?;
    Ok(())
}

/// Staging an ICE restart must not disturb the live session.
///
/// JSEP requires `createOffer` to be free of side effects, so the credentials an ICE-restart offer
/// advertises are generated but *not* installed until the local description is applied. If they
/// were installed at offer time, inbound STUN would immediately start failing its USERNAME and
/// MESSAGE-INTEGRITY checks against the new pair — and permanently so if the offer were discarded,
/// which JSEP explicitly permits.
#[test]
fn test_staged_ice_restart_keeps_live_session_authenticating() -> Result<()> {
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let local_candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    let local_priority = local_candidate.priority();
    a.add_local_candidate(local_candidate)?;

    a.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: String::new(),
        pwd: String::new(),
    });

    let original = a.ufrag_pwd.local_credentials.clone();
    let remote_addr = SocketAddr::from_str("172.17.0.3:999")?;

    // Builds a binding request authenticated with `pwd`, as the remote peer would send it.
    let inbound = |ufrag: &str, pwd: String, tie_breaker: u64| -> Result<Message> {
        let mut msg = Message::new();
        msg.build(&[
            Box::new(BINDING_REQUEST),
            Box::new(TransactionId::new()),
            Box::new(Username::new(ATTR_USERNAME, format!("{ufrag}:"))),
            Box::new(AttrControlling(tie_breaker)),
            Box::new(PriorityAttr(local_priority)),
            Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
                pwd,
                test_crypto_provider().crypto(),
            )),
            Box::new(FINGERPRINT),
        ])?;
        Ok(msg)
    };

    // Baseline: the peer's checks are accepted.
    let mut msg = inbound(&original.ufrag, original.pwd.clone(), a.tie_breaker)?;
    a.handle_inbound(Instant::now(), &mut msg, 0, remote_addr)?;

    // What `create_offer` does for an ICE restart: generate credentials for the offer to carry.
    a.generate_restart_credentials(String::new(), String::new())?;

    // The offer advertises the new pair...
    let advertised = a.get_local_credentials().clone();
    assert_ne!(
        advertised.ufrag, original.ufrag,
        "staging a restart must generate a fresh ufrag for the offer"
    );
    assert_ne!(advertised.pwd, original.pwd);

    // ...while the live session still authenticates with the old one.
    // (`Credentials` deliberately implements neither `Debug` nor `PartialEq`: `pwd` is the
    // MESSAGE-INTEGRITY key and must not reach a log line, so compare the fields directly.)
    assert_eq!(
        a.ufrag_pwd.local_credentials.ufrag, original.ufrag,
        "staging must not install the new ufrag into the live session"
    );
    assert_eq!(
        a.ufrag_pwd.local_credentials.pwd, original.pwd,
        "staging must not install the new pwd into the live session"
    );

    // The guarantee: the peer is still sending checks keyed on the original credentials, and they
    // must keep being accepted while the offer is in flight.
    let mut msg = inbound(&original.ufrag, original.pwd.clone(), a.tie_breaker)?;
    a.handle_inbound(Instant::now(), &mut msg, 0, remote_addr)
        .expect("inbound STUN keyed on the pre-restart credentials must still validate");

    // The application discards the offer and never sets a local description. The connection must
    // be exactly as it was.
    assert!(a.has_pending_restart());
    let mut msg = inbound(&original.ufrag, original.pwd.clone(), a.tie_breaker)?;
    a.handle_inbound(Instant::now(), &mut msg, 0, remote_addr)
        .expect("a discarded ICE-restart offer must leave the session working");

    // Applying it — what `set_local_description` does — installs the staged pair.
    a.apply_restart(Instant::now(), true)?;
    assert!(!a.has_pending_restart());
    assert_eq!(
        a.ufrag_pwd.local_credentials.ufrag, advertised.ufrag,
        "apply_restart must install exactly the ufrag the offer advertised"
    );
    assert_eq!(
        a.ufrag_pwd.local_credentials.pwd, advertised.pwd,
        "apply_restart must install exactly the pwd the offer advertised"
    );

    a.close(Instant::now())?;
    Ok(())
}

/// Agent events carry the instant their condition was observed at, so a consumer draining
/// `poll_event` is *told* the time rather than having to retain one and guess.
#[test]
fn test_agent_events_carry_the_instant_they_were_observed_at() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let mut a = Agent::new(
        t(0),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let host_local = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 1000,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(host_local)?;

    let relay_remote = CandidateRelayConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "1.2.3.4".to_owned(),
            port: 12340,
            component: 1,
            ..Default::default()
        },
        rel_addr: "4.3.2.1".to_owned(),
        rel_port: 43210,
        ..Default::default()
    }
    .new_candidate_relay()?;
    a.add_remote_candidate(relay_remote)?;

    a.add_pair(0, 0);
    a.set_selected_pair(t(5), Some(0));

    // Selecting a pair emits Connected *and* SelectedCandidatePairChange; both are stamped
    // with the instant that caused them, not with a reading taken at drain time.
    let stamped: Vec<_> = std::iter::from_fn(|| a.poll_event()).collect();
    assert!(!stamped.is_empty(), "selecting a pair emits events");
    for e in &stamped {
        assert_eq!(
            e.now,
            t(5),
            "event {:?} must carry the instant its condition was observed at",
            std::mem::discriminant(&e.event)
        );
    }

    a.handle_timeout(t(30))?;
    while a.poll_event().is_some() {}

    a.close(t(40))?;
    assert_eq!(a.connection_state, ConnectionState::Closed);
    let closed = a.poll_event().expect("close emits the Closed transition");
    assert!(matches!(
        closed.event,
        Event::ConnectionStateChange(ConnectionState::Closed)
    ));
    assert_eq!(closed.now, t(40), "stamped with the instant of the close");

    // Already closed, so there is no transition to report.
    a.close(t(50))?;
    assert!(a.poll_event().is_none());

    Ok(())
}

/// A `getStats` snapshot reports the instant the caller asked at, throughout — including the
/// fields that default rather than being populated from live state. Mixing virtual protocol time
/// with wall-clock timestamps in one report is worse than no report: the reader cannot tell which
/// numbers are comparable.
#[test]
fn test_stats_snapshot_reports_the_callers_instant_throughout() -> Result<()> {
    let base = Instant::now();
    let t = |secs| base + Duration::from_secs(secs);

    let mut a = Agent::new(
        t(0),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;

    let host_local = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 1000,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(host_local)?;

    let host_remote = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.3".to_owned(),
            port: 1001,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(host_remote)?;

    // Take the snapshot at an instant far from "now", so a stray wall-clock read is obvious.
    let pairs = a.get_candidate_pairs_stats(t(600));
    assert!(!pairs.is_empty(), "adding a remote candidate forms a pair");
    for p in &pairs {
        for (field, stamp) in [
            ("timestamp", p.timestamp),
            ("last_packet_sent_timestamp", p.last_packet_sent_timestamp),
            (
                "last_packet_received_timestamp",
                p.last_packet_received_timestamp,
            ),
            ("first_request_timestamp", p.first_request_timestamp),
            ("last_request_timestamp", p.last_request_timestamp),
            ("last_response_timestamp", p.last_response_timestamp),
            ("consent_expired_timestamp", p.consent_expired_timestamp),
        ] {
            assert_eq!(stamp, t(600), "{field} must report the caller's instant");
        }
    }

    let locals = a.get_local_candidates_stats(t(600));
    assert_eq!(locals.len(), 1);
    assert_eq!(locals[0].timestamp, t(600));

    let remotes = a.get_remote_candidates_stats(t(600));
    assert_eq!(remotes.len(), 1);
    assert_eq!(remotes[0].timestamp, t(600));

    // A second snapshot at a different instant reports that one, with no wall-clock time having
    // passed between the two calls.
    assert_eq!(a.get_candidate_pairs_stats(t(900))[0].timestamp, t(900));

    Ok(())
}

/// RFC 8445 §7.3.1.4: when the controlling agent receives a Binding request on a pair it had
/// already marked Failed, it must answer and also send a triggered check on that pair, so a
/// path that opened late (e.g. after a NAT binding appeared) is checked again.
#[test]
fn test_controlling_rechecks_failed_pair_on_inbound_binding_request() -> Result<()> {
    use crate::attributes::control::AttrControlled;

    let now = Instant::now();
    let config = AgentConfig {
        role: Role::Controlling,
        ..Default::default()
    };
    let mut a = Agent::new(now, Arc::new(config), test_crypto_provider())?;

    let local_candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.168.0.2".to_owned(),
            port: 7777,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(local_candidate)?;

    let remote_addr = SocketAddr::from_str("172.17.0.3:9999")?;
    let remote_candidate = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "172.17.0.3".to_owned(),
            port: 9999,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_remote_candidate(remote_candidate)?;

    a.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });

    assert_eq!(a.candidate_pairs.len(), 1);
    // The pair exhausted its retransmission budget and was failed by ping_all_candidates.
    a.candidate_pairs[0].state = CandidatePairState::Failed;
    a.candidate_pairs[0].binding_request_count = a.max_binding_requests + 1;
    a.write_outs.clear();
    a.pending_binding_requests.clear();

    let username = a.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let local_pwd = a.ufrag_pwd.local_credentials.pwd.clone();
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlled(1)),
        Box::new(PriorityAttr(1000)),
        Box::new(MessageIntegrity::new_short_term_integrity_with_provider(
            local_pwd,
            test_crypto_provider().crypto(),
        )),
        Box::new(FINGERPRINT),
    ])?;

    a.handle_binding_request(now, &msg, 0, 0);

    assert_eq!(
        a.candidate_pairs[0].state,
        CandidatePairState::InProgress,
        "a Binding request on a Failed pair must move it back to InProgress"
    );
    assert_eq!(a.candidate_pairs[0].binding_request_count, 0);
    assert_eq!(
        a.pending_binding_requests.len(),
        1,
        "a triggered check should be pending"
    );
    assert_eq!(a.pending_binding_requests[0].destination, remote_addr);

    assert_eq!(
        a.write_outs.len(),
        2,
        "expected a success response and a check"
    );
    let mut types = vec![];
    while let Some(out) = a.poll_write() {
        assert_eq!(out.transport.peer_addr, remote_addr);
        let mut m = Message::new();
        m.raw = out.message.to_vec();
        m.decode()?;
        types.push(m.typ);
    }
    assert_eq!(types, vec![BINDING_SUCCESS, BINDING_REQUEST]);

    // The next tick must keep checking the pair rather than failing it again at once.
    a.ping_all_candidates(now);
    assert_eq!(a.candidate_pairs[0].state, CandidatePairState::InProgress);

    a.close(Instant::now())?;
    Ok(())
}

// --- What an unauthenticated sender may and may not do to the agent (GHSA-g7fj-2gcr-6rrv) ---

const PEER: &str = "172.17.0.3:9999";
const LOCAL: &str = "192.168.0.2:7777";

fn host_candidate(address: &str, port: u16) -> Result<Candidate> {
    CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: address.to_owned(),
            port,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
}

/// An agent with one local candidate (`LOCAL`), one remote candidate (`PEER`) and credentials.
fn agent_with_peer(now: Instant, is_controlling: bool) -> Result<Agent> {
    let mut agent = Agent::new(
        now,
        Arc::new(AgentConfig {
            role: Role::from_controlling(is_controlling),
            multicast_dns_mode: crate::mdns::MulticastDnsMode::QueryOnly,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    agent.add_local_candidate(host_candidate("192.168.0.2", 7777)?)?;
    agent.add_remote_candidate(host_candidate("172.17.0.3", 9999)?)?;
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });
    Ok(agent)
}

/// A MESSAGE-INTEGRITY under `pwd`.
struct Signed(String);

impl Setter for Signed {
    fn add_to(&self, m: &mut Message) -> Result<()> {
        let provider = test_crypto_provider();
        MessageIntegrity::new_short_term_integrity_with_provider(self.0.clone(), provider.crypto())
            .add_to(m)
    }
}

fn signed(pwd: &str) -> Signed {
    Signed(pwd.to_owned())
}

/// A Binding request to `agent`, signed with `pwd`, with `extra` ahead of the integrity.
fn request_to(agent: &Agent, pwd: &str, extra: Box<dyn Setter>) -> Result<Message> {
    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        extra,
        Box::new(PriorityAttr(1000)),
        Box::new(signed(pwd)),
        Box::new(FINGERPRINT),
    ])?;
    Ok(msg)
}

fn datagram(now: Instant, local: &str, peer: &str, bytes: &[u8]) -> TaggedBytesMut {
    TaggedBytesMut::new(
        now,
        TransportContext::new(
            local.parse().unwrap(),
            peer.parse().unwrap(),
            TransportProtocol::UDP,
        ),
        BytesMut::from(bytes),
    )
}

/// A forged request with a winning tiebreaker must not change the role or be answered with a 487:
/// the sender does not know the password.
#[test]
fn test_role_conflict_needs_message_integrity() -> Result<()> {
    use crate::attributes::control::AttrControlled;

    for is_controlling in [true, false] {
        let now = Instant::now();
        let mut agent = agent_with_peer(now, is_controlling)?;
        agent.tie_breaker = 100;
        let conflict = || -> Box<dyn Setter> {
            if is_controlling {
                Box::new(AttrControlling(u64::MAX))
            } else {
                Box::new(AttrControlled(0))
            }
        };

        // Signed with the wrong password.
        let mut forged = request_to(&agent, "wrong", conflict())?;
        assert!(
            agent
                .handle_inbound(now, &mut forged, 0, PEER.parse().unwrap())
                .is_err()
        );
        // Not signed at all.
        let mut unsigned = Message::new();
        unsigned.build(&[
            Box::new(BINDING_REQUEST),
            Box::new(TransactionId::new()),
            conflict(),
        ])?;
        assert!(
            agent
                .handle_inbound(now, &mut unsigned, 0, PEER.parse().unwrap())
                .is_err()
        );

        assert_eq!(agent.is_controlling, is_controlling, "the role was flipped");
        assert!(agent.write_outs.is_empty(), "a forged request was answered");
        assert!(agent.poll_event().is_none());

        // The same request, properly signed, is a real conflict.
        let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
        let mut genuine = request_to(&agent, &pwd, conflict())?;
        agent.handle_inbound(now, &mut genuine, 0, PEER.parse().unwrap())?;
        assert_eq!(agent.is_controlling, !is_controlling);
    }
    Ok(())
}

/// Attributes after MESSAGE-INTEGRITY are not covered by it, and RFC 8489 §14.5 has them ignored.
/// Otherwise anyone who saw one genuine check could replay it with a role conflict, or a
/// nomination, appended.
#[test]
fn test_attributes_after_message_integrity_are_ignored() -> Result<()> {
    let now = Instant::now();

    let mut agent = agent_with_peer(now, true)?;
    agent.tie_breaker = 100;
    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    let controlled = || Box::new(crate::attributes::control::AttrControlled(5));
    let mut msg = request_to(&agent, &pwd, controlled())?;
    AttrControlling(u64::MAX).add_to(&mut msg)?;
    let _ = agent.handle_inbound(now, &mut msg, 0, PEER.parse().unwrap());
    assert!(
        agent.is_controlling,
        "an appended attribute flipped the role"
    );

    // Controlled, on a pair that is already valid: USE-CANDIDATE would select it.
    let mut agent = agent_with_peer(now, false)?;
    agent.candidate_pairs[0].state = CandidatePairState::Succeeded;
    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    let mut msg = request_to(&agent, &pwd, Box::new(AttrControlling(5)))?;
    UseCandidateAttr::new().add_to(&mut msg)?;
    agent.handle_inbound(now, &mut msg, 0, PEER.parse().unwrap())?;
    assert!(
        agent.get_selected_pair().is_none(),
        "an appended USE-CANDIDATE nominated the pair"
    );

    // Ahead of the integrity it does nominate.
    let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
    let mut msg = Message::new();
    msg.build(&[
        Box::new(BINDING_REQUEST),
        Box::new(TransactionId::new()),
        Box::new(Username::new(ATTR_USERNAME, username)),
        Box::new(AttrControlling(5)),
        Box::new(UseCandidateAttr::new()),
        Box::new(signed(&pwd)),
        Box::new(FINGERPRINT),
    ])?;
    agent.handle_inbound(now, &mut msg, 0, PEER.parse().unwrap())?;
    assert!(agent.get_selected_pair().is_some());
    Ok(())
}

/// Datagrams that anyone able to spoof the peer's address can send must not keep the connection
/// alive after the peer has gone (RFC 7675).
#[test]
fn test_unauthenticated_traffic_does_not_refresh_consent() -> Result<()> {
    let start = Instant::now();
    let step = Duration::from_secs(1);

    // `feed` is called once a second with the agent; returns the state a minute later.
    let run = |feed: &dyn Fn(&mut Agent, Instant)| -> Result<ConnectionState> {
        let mut agent = agent_with_peer(start, true)?;
        agent.set_selected_pair(start, Some(0));
        let mut now = start;
        for _ in 0..60 {
            now += step;
            feed(&mut agent, now);
            agent.handle_timeout(now)?;
            agent.write_outs.clear();
            if agent.state() == ConnectionState::Failed {
                break;
            }
        }
        Ok(agent.state())
    };

    let silent = run(&|_, _| {})?;
    assert_eq!(silent, ConnectionState::Failed);

    let non_stun = run(&|agent, now| {
        let _ = agent.handle_read(datagram(now, LOCAL, PEER, &[0xFF; 32]));
        let transport = datagram(now, LOCAL, PEER, &[]).transport;
        agent.is_valid_non_stun_traffic(now, transport);
    })?;
    assert_eq!(non_stun, ConnectionState::Failed, "non-STUN datagrams");

    let indication = run(&|agent, now| {
        let mut msg = Message::new();
        msg.build(&[
            Box::new(MessageType::new(METHOD_BINDING, CLASS_INDICATION)),
            Box::new(TransactionId::new()),
        ])
        .unwrap();
        let _ = agent.handle_read(datagram(now, LOCAL, PEER, &msg.raw));
    })?;
    assert_eq!(indication, ConnectionState::Failed, "Binding indications");

    let forged = run(&|agent, now| {
        let msg = request_to(agent, "wrong", Box::new(AttrControlling(1))).unwrap();
        let _ = agent.handle_read(datagram(now, LOCAL, PEER, &msg.raw));
    })?;
    assert_eq!(forged, ConnectionState::Failed, "forged requests");

    // A genuine response, replayed: signed, but not to any request we have outstanding.
    let mut replayed = Message::new();
    replayed.build(&[
        Box::new(BINDING_SUCCESS),
        Box::new(TransactionId::new()),
        Box::new(signed("remote_pwd")),
        Box::new(FINGERPRINT),
    ])?;
    let replay = run(&|agent, now| {
        let _ = agent.handle_read(datagram(now, LOCAL, PEER, &replayed.raw));
    })?;
    assert_eq!(replay, ConnectionState::Failed, "replayed responses");

    // What does keep it alive: the peer's own checks...
    let requests = run(&|agent, now| {
        let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
        let msg = request_to(
            agent,
            &pwd,
            Box::new(crate::attributes::control::AttrControlled(1)),
        )
        .unwrap();
        agent
            .handle_read(datagram(now, LOCAL, PEER, &msg.raw))
            .unwrap();
    })?;
    assert_eq!(requests, ConnectionState::Connected);

    // ...and its answers to ours.
    let responses = run(&|agent, now| {
        agent.check_keepalive(now);
        for pending in agent.pending_binding_requests.clone() {
            let mut msg = Message::new();
            msg.build(&[
                Box::new(BINDING_SUCCESS),
                Box::new(pending.transaction_id),
                Box::new(signed("remote_pwd")),
                Box::new(FINGERPRINT),
            ])
            .unwrap();
            agent
                .handle_read(datagram(now, LOCAL, PEER, &msg.raw))
                .unwrap();
        }
    })?;
    assert_eq!(responses, ConnectionState::Connected);
    Ok(())
}

/// Media is accepted from an address that has completed an authenticated STUN exchange, whether or
/// not it belongs to the selected pair, and from nowhere else.
#[test]
fn test_non_stun_traffic_needs_an_authenticated_source() -> Result<()> {
    let now = Instant::now();
    let mut agent = agent_with_peer(now, false)?;
    let accepts = |agent: &mut Agent, peer: &str| {
        let transport = datagram(now, LOCAL, peer, &[]).transport;
        agent.is_valid_non_stun_traffic(now, transport)
    };

    // Signaled, but has not proved itself.
    assert!(!accepts(&mut agent, PEER));
    let rebound = "203.0.113.7:4242";
    assert!(!accepts(&mut agent, rebound));

    let forged = request_to(&agent, "wrong", Box::new(AttrControlling(1)))?;
    let _ = agent.handle_read(datagram(now, LOCAL, PEER, &forged.raw));
    assert!(!accepts(&mut agent, PEER));

    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    let genuine = request_to(&agent, &pwd, Box::new(AttrControlling(1)))?;
    agent.handle_read(datagram(now, LOCAL, PEER, &genuine.raw))?;
    assert!(accepts(&mut agent, PEER));
    assert!(!accepts(&mut agent, rebound));

    // The peer's NAT rebinds: its next check comes from a new address, and so does its media.
    let genuine = request_to(&agent, &pwd, Box::new(AttrControlling(1)))?;
    agent.handle_read(datagram(now, LOCAL, rebound, &genuine.raw))?;
    assert!(accepts(&mut agent, rebound));
    // Only that address, not its neighbours.
    assert!(!accepts(&mut agent, "203.0.113.7:4243"));

    // An ICE restart starts over.
    agent.apply_restart(now, true)?;
    assert!(!accepts(&mut agent, PEER));
    Ok(())
}

const MDNS_NAME: &str = "61b445d2-6503-41ac-96ce-ee3edac00e9f.local";

fn mdns_candidate(name: &str, port: u16) -> Result<Candidate> {
    unmarshal_candidate(&format!(
        "1114572465 1 udp 2113939711 {name} {port} typ host"
    ))
}

/// The mDNS answer another agent would give for `MDNS_NAME`.
fn mdns_answer() -> Result<BytesMut> {
    let mut server = Mdns::new(
        Instant::now(),
        mdns::MdnsConfig::default()
            .with_local_names(vec![MDNS_NAME.to_owned()])
            .with_local_ip("10.0.0.66".parse().unwrap()),
    );
    let mut client = Mdns::new(Instant::now(), mdns::MdnsConfig::default());
    client.query_now(Instant::now(), MDNS_NAME);
    let mut query = client.poll_write().expect("a query");
    query.transport.peer_addr = "10.0.0.1:5353".parse().unwrap();
    server.handle_read(query)?;
    Ok(server.poll_write().expect("an answer").message)
}

/// Anyone can send from port 5353. Only what arrives on the mDNS socket is mDNS.
#[test]
fn test_mdns_answer_is_taken_only_from_the_mdns_socket() -> Result<()> {
    let now = Instant::now();
    let answer = mdns_answer()?;
    let attacker = "203.0.113.66:5353";

    let mut agent = agent_with_peer(now, true)?;
    agent.add_remote_candidate(mdns_candidate(MDNS_NAME, 61163)?)?;
    agent.handle_timeout(now)?;

    let _ = agent.handle_read(datagram(now, LOCAL, attacker, &answer));
    assert_eq!(
        agent.get_remote_candidates().len(),
        1,
        "an answer on an ICE socket resolved the query"
    );
    assert_eq!(agent.mdns_queries.len(), 1);

    agent.handle_read(datagram(now, "0.0.0.0:5353", "10.0.0.66:5353", &answer))?;
    assert_eq!(agent.get_remote_candidates().len(), 2);
    assert!(agent.mdns_queries.is_empty());

    // A peer that happens to use port 5353 is still an ICE peer.
    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    let check = request_to(
        &agent,
        &pwd,
        Box::new(crate::attributes::control::AttrControlled(1)),
    )?;
    agent.handle_read(datagram(now, LOCAL, "10.0.0.9:5353", &check.raw))?;
    assert!(
        agent
            .find_remote_candidate("10.0.0.9:5353".parse().unwrap())
            .is_some()
    );
    Ok(())
}

/// Every remote candidate is paired with every local one, so their number is bounded however they
/// arrive: signaled, peer-reflexive, or resolved from mDNS.
#[test]
fn test_remote_candidates_are_capped() -> Result<()> {
    let now = Instant::now();
    let mut agent = agent_with_peer(now, true)?;
    agent.add_remote_candidate(mdns_candidate(MDNS_NAME, 61163)?)?;
    agent.handle_timeout(now)?;

    for port in 1..=2 * MAX_REMOTE_CANDIDATES as u16 {
        agent.add_remote_candidate(host_candidate("10.1.0.1", port)?)?;
    }
    assert_eq!(agent.get_remote_candidates().len(), MAX_REMOTE_CANDIDATES);
    assert_eq!(agent.candidate_pairs.len(), MAX_REMOTE_CANDIDATES);

    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    for port in 1..=10 {
        let check = request_to(
            &agent,
            &pwd,
            Box::new(crate::attributes::control::AttrControlled(1)),
        )?;
        let _ = agent.handle_read(datagram(
            now,
            LOCAL,
            &format!("10.2.0.1:{port}"),
            &check.raw,
        ));
    }
    let answer = mdns_answer()?;
    agent.handle_read(datagram(now, "0.0.0.0:5353", "10.0.0.66:5353", &answer))?;
    assert_eq!(agent.get_remote_candidates().len(), MAX_REMOTE_CANDIDATES);
    assert_eq!(agent.candidate_pairs.len(), MAX_REMOTE_CANDIDATES);

    // Known candidates keep working, and a restart makes room again.
    let check = request_to(
        &agent,
        &pwd,
        Box::new(crate::attributes::control::AttrControlled(1)),
    )?;
    agent.handle_read(datagram(now, LOCAL, PEER, &check.raw))?;
    agent.apply_restart(now, true)?;
    assert!(agent.add_remote_candidate(host_candidate("10.3.0.1", 1)?)?);
    Ok(())
}

/// A `.local` name that never resolves is queried for as long as it is held, so their number is
/// bounded too. Queries do not time out by default, so the bound must not be used up by the same
/// candidate signaled again on each renegotiation, nor by names from before an ICE restart.
#[test]
fn test_pending_mdns_queries_are_capped() -> Result<()> {
    let now = Instant::now();
    let name = |i: usize| format!("61b445d2-6503-41ac-96ce-{i:012}.local");
    let mut agent = agent_with_peer(now, true)?;

    for _ in 0..2 * MAX_PENDING_MDNS_QUERIES {
        agent.add_remote_candidate(mdns_candidate(&name(0), 1000)?)?;
    }
    assert_eq!(agent.mdns_queries.len(), 1, "one query per candidate");

    for i in 0..2 * MAX_PENDING_MDNS_QUERIES {
        agent.add_remote_candidate(mdns_candidate(&name(i), 1000)?)?;
    }
    assert_eq!(agent.mdns_queries.len(), MAX_PENDING_MDNS_QUERIES);
    let pending = |agent: &Agent| agent.mdns.as_ref().unwrap().pending_query_count();
    assert_eq!(pending(&agent), MAX_PENDING_MDNS_QUERIES);

    agent.handle_timeout(now)?;
    agent.apply_restart(now, true)?;
    assert!(agent.mdns_queries.is_empty());
    assert_eq!(pending(&agent), 0, "the old queries are still being sent");

    agent.add_remote_candidate(mdns_candidate(MDNS_NAME, 61163)?)?;
    assert_eq!(agent.mdns_queries.len(), 1);
    agent.handle_timeout(now)?;
    let answer = mdns_answer()?;
    agent.handle_read(datagram(now, "0.0.0.0:5353", "10.0.0.66:5353", &answer))?;
    assert_eq!(agent.get_remote_candidates().len(), 1);

    // Signaled again once resolved, it is not looked up again.
    agent.add_remote_candidate(mdns_candidate(MDNS_NAME, 61163)?)?;
    assert!(agent.mdns_queries.is_empty());
    Ok(())
}

#[test]
fn test_connected_poll_timeout_uses_keepalive_interval() -> Result<()> {
    use sansio::Protocol;

    let start = Instant::now();
    let cfg = |is_controlling: bool| {
        Arc::new(AgentConfig {
            role: Role::from_controlling(is_controlling),
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        })
    };

    let mut a = Agent::new(start, cfg(true), test_crypto_provider())?;
    let mut b = Agent::new(start, cfg(false), test_crypto_provider())?;

    let cand_a = host_candidate("192.0.2.1", 5000)?;
    let cand_b = host_candidate("198.51.100.1", 6000)?;

    a.add_local_candidate(cand_a.clone())?;
    a.add_remote_candidate(cand_b.clone())?;
    let b_creds = b.get_local_credentials().clone();
    a.set_remote_credentials(b_creds.ufrag, b_creds.pwd)?;

    b.add_local_candidate(cand_b)?;
    b.add_remote_candidate(cand_a)?;
    let a_creds = a.get_local_credentials().clone();
    b.set_remote_credentials(a_creds.ufrag, a_creds.pwd)?;

    let mut now = start;
    for _ in 0..32 {
        a.handle_timeout(now)?;
        b.handle_timeout(now)?;

        while let Some(mut msg) = a.poll_write() {
            std::mem::swap(&mut msg.transport.local_addr, &mut msg.transport.peer_addr);
            b.handle_read(msg)?;
        }
        while let Some(mut msg) = b.poll_write() {
            std::mem::swap(&mut msg.transport.local_addr, &mut msg.transport.peer_addr);
            a.handle_read(msg)?;
        }

        if a.state() == ConnectionState::Connected && b.state() == ConnectionState::Connected {
            break;
        }
        now = [a.poll_timeout(), b.poll_timeout()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(now + DEFAULT_CHECK_INTERVAL);
    }

    assert_eq!(a.state(), ConnectionState::Connected);
    assert_eq!(b.state(), ConnectionState::Connected);

    // Trigger one timeout tick after Connected so `last_connection_state` and `last_checking_time`
    // advance to the connected state, then check the scheduled wakeup interval.
    let t_a = a
        .poll_timeout()
        .expect("connected agent a must have timeout");
    let t_b = b
        .poll_timeout()
        .expect("connected agent b must have timeout");
    a.handle_timeout(t_a)?;
    b.handle_timeout(t_b)?;

    assert_eq!(
        a.poll_timeout(),
        Some(t_a + DEFAULT_KEEPALIVE_INTERVAL),
        "connected controlling agent must wake at keepalive_interval (2s), not DEFAULT_CHECK_INTERVAL (200ms)"
    );
    assert_eq!(
        b.poll_timeout(),
        Some(t_b + DEFAULT_KEEPALIVE_INTERVAL),
        "connected controlled agent must wake at keepalive_interval (2s), not DEFAULT_CHECK_INTERVAL (200ms)"
    );

    a.close(Instant::now())?;
    b.close(Instant::now())?;
    Ok(())
}

#[test]
fn test_get_timeout_interval_respects_state_and_zero_fallbacks() -> Result<()> {
    let now = Instant::now();

    // Default config in Connected and Disconnected uses keepalive_interval (2s).
    let mut agent = agent_with_peer(now, true)?;
    agent.last_connection_state = ConnectionState::Connected;
    assert_eq!(agent.get_timeout_interval(), DEFAULT_KEEPALIVE_INTERVAL);
    agent.last_connection_state = ConnectionState::Disconnected;
    assert_eq!(agent.get_timeout_interval(), DEFAULT_KEEPALIVE_INTERVAL);

    // Zero keepalive_interval (disabled) falls back to disconnected_timeout / failed_timeout.
    let mut no_keepalive = Agent::new(
        now,
        Arc::new(AgentConfig {
            keepalive_interval: Some(Duration::ZERO),
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    no_keepalive.last_connection_state = ConnectionState::Connected;
    assert_eq!(
        no_keepalive.get_timeout_interval(),
        DEFAULT_DISCONNECTED_TIMEOUT
    );

    // Zero keepalive_interval and zero disconnected_timeout falls back to failed_timeout.
    let mut only_failed = Agent::new(
        now,
        Arc::new(AgentConfig {
            keepalive_interval: Some(Duration::ZERO),
            disconnected_timeout: Some(Duration::ZERO),
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    only_failed.last_connection_state = ConnectionState::Connected;
    assert_eq!(only_failed.get_timeout_interval(), DEFAULT_FAILED_TIMEOUT);

    // All timeouts zero falls back to DEFAULT_CHECK_INTERVAL so poll_timeout never returns 0.
    let mut all_zero = Agent::new(
        now,
        Arc::new(AgentConfig {
            keepalive_interval: Some(Duration::ZERO),
            disconnected_timeout: Some(Duration::ZERO),
            failed_timeout: Some(Duration::ZERO),
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    all_zero.last_connection_state = ConnectionState::Connected;
    assert_eq!(all_zero.get_timeout_interval(), DEFAULT_CHECK_INTERVAL);

    // Custom check_interval longer than DEFAULT_CHECK_INTERVAL is preserved while Checking.
    let custom_check = Duration::from_millis(500);
    let mut slow_check = Agent::new(
        now,
        Arc::new(AgentConfig {
            check_interval: custom_check,
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    slow_check.last_connection_state = ConnectionState::Checking;
    assert_eq!(slow_check.get_timeout_interval(), custom_check);

    Ok(())
}

/// A controlled agent with one host candidate and the remote credentials.
fn controlled_agent(now: Instant, lite: bool) -> Result<Agent> {
    let mut agent = Agent::new(
        now,
        Arc::new(AgentConfig {
            lite,
            candidate_types: vec![CandidateType::Host],
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    agent.add_local_candidate(host_candidate("192.168.0.2", 7777)?)?;
    agent.ufrag_pwd.remote_credentials = Some(Credentials {
        ufrag: "remote_ufrag".to_string(),
        pwd: "remote_pwd".to_string(),
    });
    Ok(agent)
}

/// Delivers a check from `from`, with USE-CANDIDATE when `nominate`, and returns the classes of
/// what the agent sent.
fn check_from(
    agent: &mut Agent,
    now: Instant,
    from: &str,
    nominate: bool,
) -> Result<Vec<MessageClass>> {
    let pwd = agent.ufrag_pwd.local_credentials.pwd.clone();
    let extra: Box<dyn Setter> = if nominate {
        Box::new(UseCandidateAttr::new())
    } else {
        Box::new(AttrControlling(1))
    };
    let mut msg = request_to(agent, &pwd, extra)?;
    agent.write_outs.clear();
    agent.handle_inbound(now, &mut msg, 0, from.parse()?)?;
    let mut sent = vec![];
    while let Some(transmit) = agent.poll_write() {
        let mut m = Message::new();
        m.unmarshal_binary(&transmit.message)?;
        sent.push(m.typ.class);
    }
    Ok(sent)
}

fn selected_remote(agent: &Agent) -> Option<SocketAddr> {
    agent
        .get_selected_candidate_pair()
        .map(|(_, remote)| remote.addr())
}

fn selection_changes(agent: &mut Agent) -> Vec<SocketAddr> {
    std::iter::from_fn(|| agent.poll_event())
        .filter_map(|e| match e.event {
            Event::SelectedCandidatePairChange(_, remote) => Some(remote.addr()),
            _ => None,
        })
        .collect()
}

/// rtc#348: a browser against a lite agent moves its nomination to another pair, and the lite
/// agent must follow it, or it keeps sending to, and checking consent on, a pair the browser has
/// left. RFC 8445 Section 7.3.2: an accepted nomination makes its pair valid and nominated, so it
/// does not wait for a check of the lite agent's own on that pair either.
#[test]
fn test_lite_controlled_agent_follows_the_latest_nomination() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, true)?;
    let (a, b) = ("172.17.0.3:9999", "172.17.0.4:9999");

    // Checks without USE-CANDIDATE are answered and select nothing.
    for from in [a, b] {
        let sent = check_from(&mut agent, now, from, false)?;
        assert!(sent.contains(&CLASS_SUCCESS_RESPONSE), "{sent:?}");
    }
    assert_eq!(None, selected_remote(&agent));
    assert!(selection_changes(&mut agent).is_empty());

    // Each nomination selects its pair, though no check of the agent's own on it has been
    // answered, and a repeated one changes nothing.
    for (from, changes) in [(a, 1), (a, 0), (b, 1), (b, 0), (a, 1)] {
        assert_eq!(
            vec![CLASS_SUCCESS_RESPONSE],
            check_from(&mut agent, now, from, true)?
        );
        assert_eq!(
            Some(from.parse()?),
            selected_remote(&agent),
            "nominated from {from}"
        );
        assert_eq!(
            changes,
            selection_changes(&mut agent).len(),
            "nominated from {from}"
        );
    }
    assert_eq!(ConnectionState::Connected, agent.connection_state);

    agent.close(Instant::now())?;
    Ok(())
}

/// A full controlled agent keeps the first nomination: RFC 8445 Section 8.1.1 lets a full
/// controlling agent nominate only once per session.
#[test]
fn test_full_controlled_agent_keeps_the_first_nomination() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (a, b) = ("172.17.0.3:9999", "172.17.0.4:9999");

    for from in [a, b] {
        let sent = check_from(&mut agent, now, from, false)?;
        assert!(
            sent.contains(&CLASS_REQUEST),
            "a full agent checks back: {sent:?}"
        );
    }
    for pair in &mut agent.candidate_pairs {
        pair.state = CandidatePairState::Succeeded;
    }
    for from in [a, b] {
        check_from(&mut agent, now, from, true)?;
        assert_eq!(
            Some(a.parse()?),
            selected_remote(&agent),
            "nominated from {from}"
        );
    }

    agent.close(Instant::now())?;
    Ok(())
}

/// RFC 8445 Section 8.1.1: when a controlling agent nominates several pairs anyway, the controlled
/// agent MUST use the one with the highest priority. A full controlled agent that selected a pair
/// follows a later nomination of a strictly better pair, and ignores a worse or equal one
/// (the success response is still sent: the check itself is valid).
/// rtc#494.
#[test]
fn test_full_controlled_agent_follows_a_nomination_of_a_higher_priority_pair() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (low, mid, high) = ("172.17.0.3:9999", "172.17.0.4:9999", "172.17.0.5:9999");

    for from in [low, mid, high] {
        check_from(&mut agent, now, from, false)?;
    }
    // Remote priorities decide the pair priority; the checks all carried the same one.
    for (pair, remote_priority) in agent.candidate_pairs.iter_mut().zip([100, 200, 300]) {
        pair.remote_priority = remote_priority;
        pair.state = CandidatePairState::Succeeded;
    }
    assert!(agent.candidate_pairs[0].priority() < agent.candidate_pairs[1].priority());
    assert!(agent.candidate_pairs[1].priority() < agent.candidate_pairs[2].priority());
    assert!(selection_changes(&mut agent).is_empty());

    // (nominated from, expected selection, expected selection-change events)
    for (from, selected, changes) in [
        (low, low, 1),   // the first nomination selects
        (low, low, 0),   // repeated: nothing changes
        (high, high, 1), // better: follow
        (mid, high, 0),  // worse: keep, whatever the arrival order
        (low, high, 0),
        (high, high, 0),
    ] {
        let sent = check_from(&mut agent, now, from, true)?;
        assert!(sent.contains(&CLASS_SUCCESS_RESPONSE), "{sent:?}");
        assert_eq!(
            Some(selected.parse()?),
            selected_remote(&agent),
            "nominated from {from}"
        );
        assert_eq!(
            changes,
            selection_changes(&mut agent).len(),
            "nominated from {from}"
        );
    }

    agent.close(Instant::now())?;
    Ok(())
}

/// Answers the agent's outstanding check to `from` with a success response.
fn answer_check(agent: &mut Agent, now: Instant, from: &str) -> Result<()> {
    let addr: SocketAddr = from.parse()?;
    let id = agent
        .pending_binding_requests
        .iter()
        .find(|r| r.destination == addr)
        .map(|r| r.transaction_id)
        .expect("a check to the nominated address is outstanding");
    let mut response = Message::new();
    response.build(&[
        Box::new(BINDING_SUCCESS),
        Box::new(id),
        Box::new(signed("remote_pwd")),
        Box::new(FINGERPRINT),
    ])?;
    agent.handle_inbound(now, &mut response, 0, addr)?;
    Ok(())
}

/// A browser whose address changes keeps nominating, from the new address and with the same
/// priority. A full controlled agent must follow once its selected pair is silent, or it stays on
/// the dead pair until it fails.
#[test]
fn test_full_controlled_agent_leaves_a_silent_pair_for_a_nominated_one() -> Result<()> {
    let mut now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (old, new) = ("172.17.0.3:9999", "172.17.0.3:10000");
    check_from(&mut agent, now, old, true)?;
    answer_check(&mut agent, now, old)?;
    assert_eq!(Some(old.parse()?), selected_remote(&agent));

    let new_addr: SocketAddr = new.parse()?;
    for second in 1..=40 {
        now += Duration::from_secs(1);
        while let Some(at) = agent.poll_timeout().filter(|at| *at <= now) {
            agent.handle_timeout(at)?;
        }
        check_from(&mut agent, now, new, true)?;
        if agent
            .pending_binding_requests
            .iter()
            .any(|r| r.destination == new_addr)
        {
            answer_check(&mut agent, now, new)?;
        }

        // While the old pair may still be alive, an equal one does not replace it.
        let expected = if second < 5 { old } else { new };
        if second < 5 || second > 7 {
            assert_eq!(
                Some(expected.parse()?),
                selected_remote(&agent),
                "after {second} s"
            );
        }
    }
    assert_eq!(ConnectionState::Connected, agent.connection_state);

    agent.close(now)?;
    Ok(())
}

#[test]
fn test_renominating_a_disconnected_pair_does_not_report_a_pair_change() -> Result<()> {
    let start = Instant::now();
    let mut agent = controlled_agent(start, false)?;
    let peer = "172.17.0.3:9999";
    check_from(&mut agent, start, peer, true)?;
    answer_check(&mut agent, start, peer)?;
    assert_eq!(
        vec![peer.parse::<SocketAddr>()?],
        selection_changes(&mut agent)
    );

    let now = start + agent.disconnected_timeout + Duration::from_millis(1);
    agent.validate_selected_pair(now);
    assert_eq!(ConnectionState::Disconnected, agent.connection_state);
    check_from(&mut agent, now, peer, true)?;

    assert_eq!(ConnectionState::Connected, agent.connection_state);
    assert_eq!(Some(peer.parse()?), selected_remote(&agent));
    assert!(selection_changes(&mut agent).is_empty());
    agent.close(now)?;
    Ok(())
}

/// The connection state can lag behind the authenticated traffic on the selected pair.
#[test]
fn test_lower_nomination_does_not_replace_a_recovered_pair() -> Result<()> {
    let start = Instant::now();
    let mut agent = controlled_agent(start, false)?;
    let (old, new) = ("172.17.0.3:9999", "172.17.0.3:10000");
    check_from(&mut agent, start, old, true)?;
    answer_check(&mut agent, start, old)?;
    set_remote_priority(&mut agent, old, 200);

    let now = start + agent.disconnected_timeout + Duration::from_millis(1);
    agent.validate_selected_pair(now);
    assert_eq!(ConnectionState::Disconnected, agent.connection_state);
    check_from(&mut agent, now, old, false)?;
    answer_check(&mut agent, now, old)?;
    // No timeout has run since the original path recovered.
    assert_eq!(ConnectionState::Disconnected, agent.connection_state);
    check_from(&mut agent, now, new, true)?;
    set_remote_priority(&mut agent, new, 100);
    answer_check(&mut agent, now, new)?;

    assert_eq!(Some(old.parse()?), selected_remote(&agent));
    assert_eq!(
        vec![old.parse::<SocketAddr>()?],
        selection_changes(&mut agent)
    );
    agent.close(now)?;
    Ok(())
}

/// Sets the remote priority of the pair to `from`, and so the pair's priority.
fn set_remote_priority(agent: &mut Agent, from: &str, priority: u32) {
    let addr: SocketAddr = from.parse().unwrap();
    let remote = &agent.remote_candidates;
    let pair = agent
        .candidate_pairs
        .iter_mut()
        .find(|p| remote[p.remote_index].addr() == addr)
        .unwrap();
    pair.remote_priority = priority;
}

/// RFC 8445 Section 7.3.1.5: a nomination that arrives before the controlled agent's own check on
/// the pair has succeeded is not dropped: the agent checks the pair, and selects it when the
/// check succeeds. Without that, a peer that nominates a pair once leaves the controlled side
/// unselected until its next USE-CANDIDATE check. Section 8.1.1 still applies to the pair then:
/// it takes over only if it is better than the selected one.
/// rtc#494.
#[test]
fn test_full_controlled_agent_applies_a_nomination_when_its_check_succeeds() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (a, b, c) = ("172.17.0.3:9999", "172.17.0.4:9999", "172.17.0.5:9999");

    // The nomination of a pair that is not valid yet is answered and triggers a check; nothing
    // is selected before the check succeeds.
    let sent = check_from(&mut agent, now, a, true)?;
    assert!(sent.contains(&CLASS_SUCCESS_RESPONSE), "{sent:?}");
    assert!(sent.contains(&CLASS_REQUEST), "{sent:?}");
    assert_eq!(None, selected_remote(&agent));
    assert!(selection_changes(&mut agent).is_empty());

    answer_check(&mut agent, now, a)?;
    assert_eq!(Some(a.parse()?), selected_remote(&agent));
    assert_eq!(
        vec![a.parse::<SocketAddr>()?],
        selection_changes(&mut agent)
    );
    set_remote_priority(&mut agent, a, 200);

    // A worse pair that is nominated and then validated does not take the selection over...
    check_from(&mut agent, now, b, true)?;
    set_remote_priority(&mut agent, b, 100);
    answer_check(&mut agent, now, b)?;
    assert_eq!(Some(a.parse()?), selected_remote(&agent));
    assert!(selection_changes(&mut agent).is_empty());

    // ... and a better one does.
    check_from(&mut agent, now, c, true)?;
    set_remote_priority(&mut agent, c, 300);
    answer_check(&mut agent, now, c)?;
    assert_eq!(Some(c.parse()?), selected_remote(&agent));
    assert_eq!(
        vec![c.parse::<SocketAddr>()?],
        selection_changes(&mut agent)
    );

    agent.close(Instant::now())?;
    Ok(())
}

/// The number of checks to `to` among what the agent sends.
fn checks_to(agent: &mut Agent, to: &str) -> usize {
    let to: SocketAddr = to.parse().unwrap();
    std::iter::from_fn(|| agent.poll_write())
        .filter(|transmit| {
            let mut m = Message::new();
            m.unmarshal_binary(&transmit.message).unwrap();
            transmit.transport.peer_addr == to && m.typ.class == CLASS_REQUEST
        })
        .count()
}

/// The answer to an early nomination ends the retransmissions of the peer, so the agent itself
/// repeats its check of the pair, with all attempts even if the pair had failed before (RFC 8445
/// Section 7.3.1.4). Once they are used up, the nomination is over (Section 7.3.1.5).
#[test]
fn test_full_controlled_agent_repeats_the_check_of_a_nominated_pair() -> Result<()> {
    let (a, b) = ("172.17.0.3:9999", "172.17.0.4:9999");
    for (a_is_selected, b_has_failed) in
        [(true, false), (true, true), (false, false), (false, true)]
    {
        let case = format!("selected: {a_is_selected}, failed before: {b_has_failed}");
        let mut now = Instant::now();
        let mut agent = controlled_agent(now, false)?;
        agent.update_connection_state(now, ConnectionState::Checking);
        if a_is_selected {
            check_from(&mut agent, now, a, true)?;
            answer_check(&mut agent, now, a)?;
            set_remote_priority(&mut agent, a, 100);
            assert_eq!(Some(a.parse()?), selected_remote(&agent));
        }
        check_from(&mut agent, now, b, false)?;
        set_remote_priority(&mut agent, b, 200);
        let pair_b = agent.candidate_pairs.len() - 1;
        if b_has_failed {
            agent.candidate_pairs[pair_b].state = CandidatePairState::Failed;
            agent.candidate_pairs[pair_b].binding_request_count = u16::MAX;
        }
        agent.pending_binding_requests.clear();
        let before = selected_remote(&agent);

        // The agent asks to be called for each check.
        let run = |agent: &mut Agent, now: &mut Instant, duration| -> Result<usize> {
            let end = *now + duration;
            let mut checks = 0;
            while let Some(next) = agent.poll_timeout().filter(|next| *next <= end) {
                *now = next.max(*now);
                agent.handle_timeout(*now)?;
                checks += checks_to(agent, b);
            }
            *now = end;
            Ok(checks)
        };

        // Only a later check is answered.
        check_from(&mut agent, now, b, true)?;
        let checks = run(&mut agent, &mut now, Duration::from_millis(500))?;
        assert!(checks >= 2, "{case}: {checks}");
        assert_eq!(before, selected_remote(&agent), "{case}");
        answer_check(&mut agent, now, b)?;
        assert_eq!(Some(b.parse()?), selected_remote(&agent), "{case}");
        assert_eq!(0, run(&mut agent, &mut now, Duration::from_millis(500))?);
        agent.close(now)?;

        // None is answered in time. Then a check that the peer did not nominate selects nothing.
        if a_is_selected {
            let mut agent = controlled_agent(now, false)?;
            check_from(&mut agent, now, a, true)?;
            answer_check(&mut agent, now, a)?;
            set_remote_priority(&mut agent, a, 100);
            check_from(&mut agent, now, b, true)?;
            set_remote_priority(&mut agent, b, 200);
            let checks = run(&mut agent, &mut now, Duration::from_secs(3))?;
            assert_eq!(usize::from(agent.max_binding_requests) + 1, checks);
            assert_eq!(CandidatePairState::Failed, agent.candidate_pairs[1].state);
            // An answer to one of them, on a slow path, still counts.
            let mut late = agent.pending_binding_requests.clone();
            agent.pending_binding_requests.clear();
            check_from(&mut agent, now, b, false)?;
            answer_check(&mut agent, now, b)?;
            assert_eq!(
                CandidatePairState::Succeeded,
                agent.candidate_pairs[1].state
            );
            assert_eq!(Some(a.parse()?), selected_remote(&agent));
            late.retain(|request| request.destination == b.parse().unwrap());
            agent.pending_binding_requests = late;
            answer_check(&mut agent, now, b)?;
            assert_eq!(Some(b.parse()?), selected_remote(&agent));
            agent.close(now)?;
        }
    }
    Ok(())
}

/// A nomination that the agent received as controlled agent is over when it takes the other role.
#[test]
fn test_role_switch_ends_a_pending_nomination() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let a = "172.17.0.3:9999";
    check_from(&mut agent, now, a, true)?;
    agent.switch_role(now);
    agent.switch_role(now);
    answer_check(&mut agent, now, a)?;
    assert_eq!(
        CandidatePairState::Succeeded,
        agent.candidate_pairs[0].state
    );
    assert_eq!(None, selected_remote(&agent));
    agent.close(now)?;
    Ok(())
}

/// The priority of a peer-reflexive candidate is the one in the check (RFC 8445 Section 7.3.1.3). A
/// relayed address that was not signaled yet does not win over a better pair.
#[test]
fn test_peer_reflexive_candidate_has_the_priority_of_the_check() -> Result<()> {
    const SRFLX: u32 = 1_694_498_815;
    const RELAY: u32 = 16_777_215;
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (srflx, relay) = ("172.17.0.3:9999", "172.17.0.4:9999");

    for (from, priority) in [(srflx, SRFLX), (relay, RELAY)] {
        let mut request = Message::new();
        let username = agent.ufrag_pwd.local_credentials.ufrag.clone() + ":remote_ufrag";
        request.build(&[
            Box::new(BINDING_REQUEST),
            Box::new(TransactionId::new()),
            Box::new(Username::new(ATTR_USERNAME, username)),
            Box::new(UseCandidateAttr::new()),
            Box::new(PriorityAttr(priority)),
            Box::new(signed(&agent.ufrag_pwd.local_credentials.pwd)),
            Box::new(FINGERPRINT),
        ])?;
        agent.handle_inbound(now, &mut request, 0, from.parse()?)?;
        answer_check(&mut agent, now, from)?;
        let pair = agent.candidate_pairs.last().unwrap();
        assert_eq!(priority, pair.remote_priority);
        assert_eq!(
            priority,
            agent.remote_candidates[pair.remote_index].priority()
        );
        assert_eq!(Some(srflx.parse()?), selected_remote(&agent));
    }

    agent.close(now)?;
    Ok(())
}

/// Every accepted nomination of a valid pair sets its nominated flag (RFC 8445 Section 7.3.1.5),
/// also if a better pair stays selected.
#[test]
fn test_nominated_flag_of_a_pair_that_is_not_selected() -> Result<()> {
    let now = Instant::now();
    let mut agent = controlled_agent(now, false)?;
    let (a, b) = ("172.17.0.3:9999", "172.17.0.4:9999");
    for (from, priority) in [(a, 200), (b, 100)] {
        check_from(&mut agent, now, from, false)?;
        set_remote_priority(&mut agent, from, priority);
        answer_check(&mut agent, now, from)?;
        assert!(!agent.candidate_pairs.last().unwrap().nominated);
        check_from(&mut agent, now, from, true)?;
        assert!(agent.candidate_pairs.last().unwrap().nominated);
    }
    assert_eq!(Some(a.parse()?), selected_remote(&agent));
    agent.close(now)?;
    Ok(())
}

/// rtc#410: a full controlling agent against a lite controlled one, over an in-memory link
/// whose NAT can rebind the controlling agent to a new address.
mod nomination_toward_a_lite_agent {
    use super::*;
    use stun::attributes::ATTR_USE_CANDIDATE;

    const CONTROLLING: &str = "10.0.0.1:1000";
    const LITE: &str = "10.0.0.2:2000";
    /// Where the controlling agent appears to the lite one before the rebinding (A) and after it
    /// (B).
    const A: &str = "198.51.100.1:40000";
    const B: &str = "198.51.100.1:40001";

    struct Link {
        now: Instant,
        controlling: Agent,
        lite: Agent,
        /// The controlling agent's address as the lite agent sees it.
        mapped: SocketAddr,
        /// For each request the controlling agent sent: whether it carried USE-CANDIDATE, and
        /// whether the agent had selected a pair when it sent it.
        controlling_requests: Vec<(bool, bool)>,
    }

    impl Link {
        fn new(remote_lite: bool) -> Result<Self> {
            let now = Instant::now();
            let config = |lite| {
                Arc::new(AgentConfig {
                    lite,
                    candidate_types: vec![CandidateType::Host],
                    multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
                    ..Default::default()
                })
            };
            let mut controlling = Agent::new(now, config(false), test_crypto_provider())?;
            let mut lite = Agent::new(now, config(true), test_crypto_provider())?;
            let host = |addr: &str| -> Result<Candidate> {
                let addr: SocketAddr = addr.parse()?;
                host_candidate(&addr.ip().to_string(), addr.port())
            };
            controlling.add_local_candidate(host(CONTROLLING)?)?;
            controlling.add_remote_candidate(host(LITE)?)?;
            lite.add_local_candidate(host(LITE)?)?;

            let (c, l) = (
                controlling.get_local_credentials().clone(),
                lite.get_local_credentials().clone(),
            );
            controlling.set_remote_lite(remote_lite);
            controlling.start_connectivity_checks(now, Role::Controlling, l.ufrag, l.pwd)?;
            lite.start_connectivity_checks(now, Role::Controlled, c.ufrag, c.pwd)?;

            Ok(Self {
                now,
                controlling,
                lite,
                mapped: A.parse()?,
                controlling_requests: vec![],
            })
        }

        fn step(&mut self) -> Result<()> {
            let now = self.now;
            let selected = self.controlling.get_selected_candidate_pair().is_some();
            while let Some(out) = self.controlling.poll_write() {
                let mut m = Message::new();
                m.unmarshal_binary(&out.message)?;
                if m.typ.class == CLASS_REQUEST {
                    self.controlling_requests
                        .push((m.contains(ATTR_USE_CANDIDATE), selected));
                }
                let _ = self.lite.handle_read(TaggedBytesMut::new(
                    now,
                    TransportContext::new(LITE.parse()?, self.mapped, TransportProtocol::UDP),
                    out.message,
                ));
            }
            while let Some(out) = self.lite.poll_write() {
                // The NAT forwards only to the current mapping.
                if out.transport.peer_addr != self.mapped {
                    continue;
                }
                let _ = self.controlling.handle_read(TaggedBytesMut::new(
                    now,
                    TransportContext::new(
                        CONTROLLING.parse()?,
                        LITE.parse()?,
                        TransportProtocol::UDP,
                    ),
                    out.message,
                ));
            }

            let next = [self.controlling.poll_timeout(), self.lite.poll_timeout()]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(now + Duration::from_millis(50));
            self.now = next.max(now + Duration::from_millis(1));
            self.controlling.handle_timeout(self.now)?;
            self.lite.handle_timeout(self.now)?;
            Ok(())
        }

        /// Runs for up to `limit` of virtual time, until `done` holds.
        fn run_until(&mut self, limit: Duration, done: impl Fn(&Self) -> bool) -> Result<bool> {
            let deadline = self.now + limit;
            while self.now < deadline {
                if done(self) {
                    return Ok(true);
                }
                self.step()?;
            }
            Ok(done(self))
        }

        fn connect(&mut self) -> Result<()> {
            let connected = self.run_until(Duration::from_secs(5), |link| {
                link.controlling.get_selected_candidate_pair().is_some()
                    && link.lite.get_selected_candidate_pair().is_some()
            })?;
            assert!(connected, "both agents select a pair");
            assert_eq!(Some(A.parse()?), selected_remote(&self.lite));
            selection_changes(&mut self.lite);
            Ok(())
        }

        /// Rebinds the controlling agent to B and runs for long enough to send keepalives.
        fn rebind(&mut self) -> Result<bool> {
            self.mapped = B.parse()?;
            let b: SocketAddr = B.parse()?;
            self.run_until(Duration::from_secs(6), |link| {
                selected_remote(&link.lite) == Some(b)
            })
        }

        fn requests_after_selection(&self) -> Vec<bool> {
            self.controlling_requests
                .iter()
                .filter(|(_, selected)| *selected)
                .map(|(use_candidate, _)| *use_candidate)
                .collect()
        }
    }

    /// A controlling agent told its remote is lite nominates its selected pair on every check of
    /// it, so the lite agent follows it to its new address at the next keepalive, and the
    /// selection change is reported.
    #[test]
    fn the_lite_agent_follows_a_rebinding() -> Result<()> {
        let mut link = Link::new(true)?;
        link.connect()?;

        assert!(link.rebind()?, "the lite agent moved to the new address");
        assert_eq!(
            vec![B.parse::<SocketAddr>()?],
            selection_changes(&mut link.lite)
        );

        let after = link.requests_after_selection();
        assert!(!after.is_empty(), "keepalives were sent");
        assert!(
            after.iter().all(|&use_candidate| use_candidate),
            "every check of the selected pair nominates it: {after:?}"
        );
        // The controlling agent itself stays on its pair.
        assert_eq!(Some(LITE.parse()?), selected_remote(&link.controlling));

        link.controlling.close(Instant::now())?;
        link.lite.close(Instant::now())?;
        Ok(())
    }

    /// Unless told its remote is lite, the controlling agent behaves as before: keepalives carry
    /// no USE-CANDIDATE (a full controlled agent keeps its first nomination anyway, RFC 8445
    /// Section 8.1.1), so a lite agent does not follow the rebinding.
    #[test]
    fn keepalives_do_not_nominate_unless_the_remote_is_lite() -> Result<()> {
        let mut link = Link::new(false)?;
        link.connect()?;

        assert!(!link.rebind()?, "without a nomination the lite agent stays");
        assert_eq!(Some(A.parse()?), selected_remote(&link.lite));
        let after = link.requests_after_selection();
        assert!(!after.is_empty(), "keepalives were sent");
        assert!(
            after.iter().all(|&use_candidate| !use_candidate),
            "{after:?}"
        );

        link.controlling.close(Instant::now())?;
        link.lite.close(Instant::now())?;
        Ok(())
    }
}

#[test]
fn mapped_srflx_preserves_hidden_base_for_routing() -> Result<()> {
    let base: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    let mut a = Agent::new_with_nat_1to1_ips(
        Instant::now(),
        Arc::new(AgentConfig {
            multicast_dns_mode: MulticastDnsMode::QueryAndGather,
            multicast_dns_local_ip: Some(base.ip()),
            ..Default::default()
        }),
        test_crypto_provider(),
        &["203.0.113.1".into()],
        CandidateType::ServerReflexive,
    )?;
    a.add_local_candidate(host_candidate("10.0.0.1", 5000)?)?;
    let mapped = &a.get_local_candidates()[1];
    assert_eq!(mapped.base_addr(), base);
    assert!(mapped.marshal().contains("raddr 0.0.0.0 rport 9"));
    Ok(())
}

#[test]
fn mdns_hides_the_address_of_an_active_tcp_candidate() -> Result<()> {
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let mut a = Agent::new(
        Instant::now(),
        Arc::new(AgentConfig {
            multicast_dns_mode: MulticastDnsMode::QueryAndGather,
            multicast_dns_local_ip: Some(ip),
            ..Default::default()
        }),
        test_crypto_provider(),
    )?;
    a.add_local_candidate(unmarshal_candidate(
        "1 1 tcp 2128609279 10.0.0.1 9 typ host tcptype active",
    )?)?;
    let active = &a.get_local_candidates()[0];
    assert!(active.address().ends_with(".local"));
    assert!(!active.marshal().contains("10.0.0.1"));
    assert!(active.marshal().contains(" tcp "));

    // Its connections still belong to it, from whatever port they are.
    assert_eq!(
        a.find_local_candidate(SocketAddr::new(ip, 50000), TransportProtocol::TCP),
        Some(0)
    );
    Ok(())
}

#[test]
fn shared_external_address_keeps_both_local_bases() -> Result<()> {
    let mut a = Agent::new_with_nat_1to1_ips(
        Instant::now(),
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
        &["203.0.113.1".into()],
        CandidateType::Host,
    )?;
    a.add_remote_candidate(host_candidate("198.51.100.2", 6000)?)?;
    for ip in ["10.0.0.1", "10.0.0.2"] {
        assert!(a.add_local_candidate(host_candidate(ip, 5000)?)?);
        assert!(!a.add_local_candidate(host_candidate(ip, 5000)?)?);
        let base = SocketAddr::new(ip.parse().unwrap(), 5000);
        let index = a
            .find_local_candidate(base, TransportProtocol::UDP)
            .unwrap();
        assert_eq!(a.local_candidates[index].base_addr(), base);
        assert!(a.find_pair(index, 0).is_some());
    }
    assert_eq!(a.candidate_pairs.len(), 2);
    Ok(())
}

#[test]
fn mapped_host_and_srflx_send_one_check_per_base() -> Result<()> {
    for remote_first in [true, false] {
        let now = Instant::now();
        let mut a = Agent::new_with_nat_1to1_ips(
            now,
            Arc::new(AgentConfig::default()),
            test_crypto_provider(),
            &["203.0.113.1".into()],
            CandidateType::ServerReflexive,
        )?;
        let remote = || host_candidate("198.51.100.2", 6000);
        if remote_first {
            a.add_remote_candidate(remote()?)?;
        }
        a.add_local_candidate(host_candidate("10.0.0.1", 5000)?)?;
        if !remote_first {
            a.add_remote_candidate(remote()?)?;
        }
        a.set_remote_credentials("peer".into(), "somepassword".into())?;
        a.ping_all_candidates(now);
        assert_eq!(a.get_local_candidates().len(), 2);
        assert_eq!(a.candidate_pairs.len(), 1);
        assert_eq!(a.candidate_pairs[0].local_index, 0);
        assert_eq!(a.pending_binding_requests.len(), 1);
    }
    Ok(())
}

#[test]
fn host_arriving_after_srflx_preserves_the_checklist() -> Result<()> {
    let now = Instant::now();
    let mut a = Agent::new(
        now,
        Arc::new(AgentConfig::default()),
        test_crypto_provider(),
    )?;
    a.add_remote_candidate(host_candidate("198.51.100.2", 6000)?)?;
    let srflx = CandidateServerReflexiveConfig {
        base_config: CandidateConfig {
            network: "udp".into(),
            address: "203.0.113.1".into(),
            port: 5000,
            component: 1,
            ..Default::default()
        },
        rel_addr: "10.0.0.1".into(),
        rel_port: 5000,
        url: None,
    }
    .new_candidate_server_reflexive()?;
    a.add_local_candidate(srflx)?;
    a.candidate_pairs[0].binding_request_count = 2;
    a.add_local_candidate(host_candidate("10.0.0.1", 5000)?)?;
    assert_eq!(a.candidate_pairs.len(), 1);
    assert_eq!(a.candidate_pairs[0].binding_request_count, 2);
    assert_eq!(a.candidate_pairs[0].local_index, 1);
    assert_eq!(
        a.find_local_candidate("10.0.0.1:5000".parse().unwrap(), TransportProtocol::UDP),
        Some(1)
    );
    Ok(())
}

#[test]
fn srflx_only_mapping_uses_the_host_without_advertising_it() -> Result<()> {
    let now = Instant::now();
    let mut a = Agent::new_with_nat_1to1_ips(
        now,
        Arc::new(AgentConfig {
            candidate_types: vec![CandidateType::ServerReflexive],
            ..Default::default()
        }),
        test_crypto_provider(),
        &["203.0.113.1/10.0.0.1".into()],
        CandidateType::ServerReflexive,
    )?;
    assert!(!a.add_local_candidate(host_candidate("10.0.0.2", 5000)?)?);
    assert!(a.add_local_candidate(host_candidate("10.0.0.1", 5000)?)?);
    assert!(!a.add_local_candidate(host_candidate("10.0.0.1", 5000)?)?);
    let candidates = a.get_local_candidates();
    assert_eq!(candidates.len(), 1);
    let srflx = &candidates[0];
    assert_eq!(srflx.candidate_type(), CandidateType::ServerReflexive);
    assert_eq!(srflx.address(), "203.0.113.1");
    let base: SocketAddr = "10.0.0.1:5000".parse().unwrap();
    assert_eq!(srflx.base_addr(), base);
    assert_eq!(
        a.find_local_candidate(base, TransportProtocol::UDP),
        Some(0)
    );
    a.add_remote_candidate(host_candidate("198.51.100.2", 6000)?)?;
    a.set_remote_credentials("peer".into(), "somepassword".into())?;
    a.ping_all_candidates(now);
    assert_eq!(a.pending_binding_requests.len(), 1);
    Ok(())
}

/// When a full controlling agent nominates (RFC 8445 Section 8.1.1) toward a lite controlled one,
/// which sends no checks of its own, over an in-memory link with a one-way delay. The controlling
/// agent also has a remote candidate that never answers, with a lower priority than the lite one.
mod nomination_after_the_first_success {
    use super::*;
    use stun::attributes::ATTR_USE_CANDIDATE;

    const CONTROLLING: &str = "10.0.0.1:1000";
    const LITE: &str = "10.0.0.2:2000";
    const SILENT: &str = "10.0.0.3:3000";
    const ONE_WAY: Duration = Duration::from_millis(20);
    const CHECK_INTERVAL: Duration = Duration::from_millis(200);

    /// What the controlling agent did, by the time since checks started.
    #[derive(Debug, Default)]
    struct Record {
        /// Checks without USE-CANDIDATE to the silent candidate.
        checks_of_silent: Vec<Duration>,
        /// The first check with USE-CANDIDATE.
        nomination: Option<Duration>,
        /// The change to `Connected`.
        connected: Option<Duration>,
    }

    /// A host candidate at `addr`, with the priority its type gives it when `priority` is 0.
    fn host(addr: &str, priority: u32) -> Result<Candidate> {
        let addr: SocketAddr = addr.parse()?;
        CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                priority,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()
    }

    fn agent(
        now: Instant,
        config: AgentConfig,
        local: Candidate,
        remotes: Vec<Candidate>,
    ) -> Result<Agent> {
        let config = AgentConfig {
            candidate_types: vec![CandidateType::Host],
            multicast_dns_mode: crate::mdns::MulticastDnsMode::Disabled,
            check_interval: CHECK_INTERVAL,
            ..config
        };
        let mut agent = Agent::new(now, Arc::new(config), test_crypto_provider())?;
        agent.add_local_candidate(local)?;
        for remote in remotes {
            agent.add_remote_candidate(remote)?;
        }
        Ok(agent)
    }

    /// Starts both agents and runs them for `duration` of virtual time.
    fn run(controlling_config: AgentConfig, duration: Duration) -> Result<Record> {
        use sansio::Protocol;

        let start = Instant::now();
        let lite_candidate = host(LITE, 0)?;
        // Lower, so that the lite pair is the best one without a tie to break.
        let silent_candidate = host(SILENT, lite_candidate.priority() - 1)?;
        let mut controlling = agent(
            start,
            controlling_config,
            host(CONTROLLING, 0)?,
            vec![lite_candidate, silent_candidate],
        )?;
        let lite_config = AgentConfig {
            lite: true,
            ..Default::default()
        };
        let mut lite = agent(start, lite_config, host(LITE, 0)?, vec![])?;
        let (c, d) = (
            controlling.get_local_credentials().clone(),
            lite.get_local_credentials().clone(),
        );
        controlling.set_remote_lite(true);
        controlling.start_connectivity_checks(start, Role::Controlling, d.ufrag, d.pwd)?;
        lite.start_connectivity_checks(start, Role::Controlled, c.ufrag, c.pwd)?;

        let (controlling_addr, lite_addr, silent_addr): (SocketAddr, SocketAddr, SocketAddr) =
            (CONTROLLING.parse()?, LITE.parse()?, SILENT.parse()?);
        let mut in_flight: Vec<(Instant, TaggedBytesMut)> = vec![];
        let mut record = Record::default();
        let mut now = start;
        while now <= start + duration {
            for agent in [&mut controlling, &mut lite] {
                if agent.poll_timeout().is_some_and(|t| t <= now) {
                    agent.handle_timeout(now)?;
                }
            }
            let (arrived, later) = in_flight.into_iter().partition(|(at, _)| *at <= now);
            in_flight = later;
            for (_, msg) in arrived {
                let to = msg.transport.local_addr;
                if to == controlling_addr {
                    controlling.handle_read(msg)?;
                } else {
                    lite.handle_read(msg)?;
                }
            }

            while let Some(out) = controlling.poll_write() {
                let mut m = Message::new();
                m.unmarshal_binary(&out.message)?;
                if m.typ.class == CLASS_REQUEST {
                    if m.contains(ATTR_USE_CANDIDATE) {
                        record.nomination.get_or_insert(now - start);
                    } else if out.transport.peer_addr == silent_addr {
                        record.checks_of_silent.push(now - start);
                    }
                }
                if out.transport.peer_addr == lite_addr {
                    in_flight.push((
                        now + ONE_WAY,
                        datagram(now, LITE, CONTROLLING, &out.message),
                    ));
                }
            }
            while let Some(out) = lite.poll_write() {
                // A lite agent only answers checks (RFC 8445 Section 2.5), as ICE-lite servers
                // do. This one also sends a triggered check, which would let the controlling
                // agent nominate on receiving it, so the link drops it.
                let mut m = Message::new();
                m.unmarshal_binary(&out.message)?;
                if m.typ.class == CLASS_REQUEST {
                    continue;
                }
                in_flight.push((
                    now + ONE_WAY,
                    datagram(now, CONTROLLING, LITE, &out.message),
                ));
            }
            while let Some(event) = controlling.poll_event() {
                if let Event::ConnectionStateChange(ConnectionState::Connected) = event.event {
                    record.connected.get_or_insert(now - start);
                }
            }
            while lite.poll_event().is_some() {}

            let next = [controlling.poll_timeout(), lite.poll_timeout()]
                .into_iter()
                .flatten()
                .chain(in_flight.iter().map(|(at, _)| *at))
                .min();
            match next {
                Some(next) if next > now => now = next,
                // Whatever was due has been handled.
                Some(_) => now += Duration::from_millis(1),
                None => break,
            }
        }
        Ok(record)
    }

    /// The pair can be nominated as soon as its first check succeeds, so the check that nominates
    /// it goes out then, and not on the next tick of the check interval: the agent is connected
    /// after two round trips.
    #[test]
    fn the_nomination_follows_the_first_success() -> Result<()> {
        let record = run(AgentConfig::default(), CHECK_INTERVAL)?;

        let rtt = 2 * ONE_WAY;
        assert_eq!(Some(rtt), record.nomination, "{record:?}");
        assert_eq!(Some(2 * rtt), record.connected, "{record:?}");
        assert_eq!(vec![Duration::ZERO], record.checks_of_silent, "{record:?}");
        Ok(())
    }

    /// While the best valid pair has to wait before it can be nominated, its success brings no
    /// check forward: the other pairs are still checked on the check interval.
    #[test]
    fn a_success_before_the_acceptance_wait_keeps_the_check_interval() -> Result<()> {
        let record = run(
            AgentConfig {
                host_acceptance_min_wait: Some(Duration::from_millis(300)),
                ..Default::default()
            },
            Duration::from_millis(500),
        )?;

        assert_eq!(
            vec![Duration::ZERO, CHECK_INTERVAL],
            record.checks_of_silent,
            "{record:?}"
        );
        assert_eq!(Some(2 * CHECK_INTERVAL), record.nomination, "{record:?}");
        Ok(())
    }
}
