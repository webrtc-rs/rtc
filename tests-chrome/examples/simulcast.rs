//! F02. Chrome sends all three RIDs but generally offers no receive RIDs.
//! A second peer explicitly requests the three return encodings.
use crate::flows::{Input, fiddle_offer, start_with_offer};
use anyhow::{Context, Result, ensure};
use rtc::{
    interceptor::Registry,
    media_stream::MediaStreamTrack,
    peer_connection::{
        RTCPeerConnectionBuilder,
        configuration::{
            interceptor_registry::register_default_interceptors, media_engine::MediaEngine,
        },
        event::RTCPeerConnectionEvent,
        message::RTCMessage,
        sdp::RTCSessionDescription,
        state::RTCPeerConnectionState,
        transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate},
    },
    rtp_transceiver::rtp_sender::{
        RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
    },
    sansio::Protocol,
    shared::{TaggedBytesMut, TransportContext, TransportProtocol},
};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
const TARGET: &str = "simulcast_bidirection";

async fn browser() -> Result<()> {
    let s = fiddle_offer("f02", TARGET, &[], Input::Stdin, "").await?;
    let offer = s.offer["sdp"].as_str().unwrap();
    let answer = s.answer["sdp"].as_str().unwrap();
    ensure!(offer.matches("m=video").count() == 1 && offer.contains("a=simulcast:send f;h;q"));
    ensure!(answer.contains("a=sendrecv") && answer.contains("a=simulcast:recv f;h;q"));
    ensure!(
        !answer.contains("a=rid:low send"),
        "unrequested receive simulcast"
    );
    s.connected(&[]).await?;
    for rid in ["q", "h", "f", "all"] {
        let out=s.page.run(&format!(r#"
            const pc=__pcs[0], sender=pc.getSenders().find(s=>s.track);
            const params=sender.getParameters();
            const prev=Object.fromEntries((await __stats('outbound-rtp')).map(v=>[v.rid,v.framesEncoded||0]));
            for (const e of params.encodings) e.active='{rid}'==='all'||e.rid==='{rid}';
            await sender.setParameters(params);
            const targets='{rid}'==='all'?['q','h','f']:['{rid}'];
            for(let i=0;i<200;i++){{
                const stats=await __stats('outbound-rtp');
                if(targets.every(r=>stats.some(v=>v.rid===r && v.framesEncoded>prev[r]+5)))
                    return stats.map(v=>[v.rid,v.ssrc,v.frameWidth]);
                await new Promise(r=>setTimeout(r,100));
            }}
            throw Error('inactive Chrome layer {rid}');
        "#)).await?;
        if rid == "all" {
            for stat in out.as_array().unwrap() {
                s.ex.wait_line(
                    &format!(
                        "rid: {}, media_ssrc: {}",
                        stat[0].as_str().unwrap(),
                        stat[1]
                    ),
                    8,
                )
                .await?;
            }
        }
        if rid == "q" || rid == "all" {
            let q = out
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v[0] == "q")
                .context("quarter stream")?;
            let before = s
                .page
                .eval("__sum('inbound-rtp','video','framesDecoded')")
                .await?;
            s.page.wait(&format!("__stats('inbound-rtp').then(a=>a.some(v=>v.framesDecoded>{before}+4 && v.frameWidth==={}))",q[2]),"quarter stream decode",12).await?;
        }
    }
    s.finish(&[]).await
}

async fn native() -> Result<()> {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let local_addr = sock.local_addr()?;
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    let registry = register_default_interceptors(Registry::new(), &mut me)?;
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .with_interceptor_registry(registry)
        .build(Instant::now())?;
    let cand = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".into(),
            address: "127.0.0.1".into(),
            port: local_addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    pc.add_local_candidate(RTCIceCandidate::from(&cand).to_json()?)?;
    let inputs = ["f", "h", "q"];
    let outputs = ["high", "mid", "low"];
    let encodings = inputs
        .iter()
        .enumerate()
        .map(|(i, rid)| RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(1001 + i as u32),
                rid: rid.to_string(),
                ..Default::default()
            },
            codec: RTCRtpCodec {
                mime_type: "video/VP8".into(),
                clock_rate: 90000,
                ..Default::default()
            },
            ..Default::default()
        })
        .collect();
    let sender_id = pc.add_track(MediaStreamTrack::new(
        "stream".into(),
        "video".into(),
        "video".into(),
        RtpCodecKind::Video,
        encodings,
    ))?;
    let mut offer = pc.create_offer(None)?;
    pc.set_local_description(Instant::now(), offer.clone())?;
    // The sender API supplies send RIDs only. Signal the receiver's
    // independent RID list on this same video section.
    offer.sdp=offer.sdp.replace("a=simulcast:send f;h;q","a=rid:low recv\r\na=rid:mid recv\r\na=rid:high recv\r\na=simulcast:send f;h;q recv low;mid;high");
    let mut ex = start_with_offer(
        TARGET,
        &[],
        Input::File,
        &crate::process::encode_sdp(&serde_json::to_value(&offer)?),
    )
    .await?;
    let answer = ex.wait_sdp("answer", 20).await?;
    let sdp = answer["sdp"].as_str().unwrap();
    ensure!(
        sdp.contains("a=simulcast:recv f;h;q send low;mid;high"),
        "unexpected RID answer {:?}",
        sdp.lines()
            .filter(|l| l.starts_with("a=simulcast"))
            .collect::<Vec<_>>()
    );
    pc.set_remote_description(
        Instant::now(),
        RTCSessionDescription::answer(sdp.to_owned())?,
    )?;
    let mut sender = pc.rtp_sender(sender_id).unwrap();
    let params = &sender.get_parameters().rtp_parameters;
    let ext = |name: &str| {
        params
            .header_extensions
            .iter()
            .find(|e| e.uri.ends_with(name))
            .unwrap()
            .id as u8
    };
    let (mid, rid) = (ext(":mid"), ext(":rtp-stream-id"));
    let pt = params
        .codecs
        .iter()
        .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("video/vp8"))
        .unwrap()
        .payload_type;
    let mut timer = tokio::time::interval(Duration::from_millis(20));
    let mut buf = vec![0; 65536];
    let mut connected = false;
    let mut seq = 0u16;
    let mut streams = HashMap::new();
    let mut counts = [0; 3];
    while counts.iter().any(|&c| c < 25) {
        while let Some(packet) = pc.poll_write() {
            sock.send_to(&packet.message, packet.transport.peer_addr)
                .await?;
        }
        while let Some(event) = pc.poll_event() {
            if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) = event {
                connected = state == RTCPeerConnectionState::Connected;
            }
        }
        while let Some(msg) = pc.poll_read() {
            if let RTCMessage::RtpPacket(_, p) = msg.message {
                let i = p.payload[1] as usize;
                let label = p.header.get_extension(rid).context("no return RID")?;
                ensure!(label.as_ref() == outputs[i].as_bytes());
                ensure!(
                    streams.insert(p.header.ssrc, i).is_none_or(|old| old == i),
                    "two layers share an SSRC"
                );
                counts[i] += 1;
            }
        }
        let now = Instant::now();
        if pc.poll_timeout().is_some_and(|t| t <= now) {
            pc.handle_timeout(now)?;
            continue;
        }
        tokio::select! {
            r=sock.recv_from(&mut buf)=>{
                let(n,peer_addr)=r?;
                pc.handle_read(TaggedBytesMut{now:Instant::now(),transport:TransportContext{local_addr,peer_addr,ecn:None,transport_protocol:TransportProtocol::UDP},message:(&buf[..n]).into()})?;
            }
            _=timer.tick()=>if connected{
                seq+=1;
                for (i,name) in inputs.iter().enumerate(){
                    let mut p=rtc::rtp::Packet::default();
                    p.header.version=2;
                    p.header.marker=true;
                    p.header.payload_type=pt;
                    p.header.sequence_number=seq;
                    p.header.timestamp=u32::from(seq)*1800;
                    p.header.ssrc=1001+i as u32;
                    p.header.set_extension(mid,bytes::Bytes::from_static(b"0"))?;
                    p.header.set_extension(rid,bytes::Bytes::from_static(name.as_bytes()))?;
                    p.payload=vec![0x10,i as u8,0,0].into();
                    pc.rtp_sender(sender_id).unwrap().write_rtp(Instant::now(),p)?;
                }
            }
        }
    }
    ensure!(streams.len() == 3);
    pc.close()?;
    ensure!(ex.interrupt(5).await?.success());
    Ok(())
}
example_test!(f02_browser, 110, browser());
example_test!(f02_native, 45, native());
