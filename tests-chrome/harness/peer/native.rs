use super::{Command, Peer};
use anyhow::{Result, ensure};
use rtc::sansio::Protocol;
use std::{
    path::Path,
    time::{Duration, Instant},
};
// Packet-level companions for operations a browser may re-encode, adapt or decline.
async fn pair(offerer: &str, answerer: &str) -> Result<(Peer, Peer)> {
    let mut a = Peer::new(offerer, Default::default(), Path::new(".")).await?;
    let mut b = Peer::new(answerer, Default::default(), Path::new(".")).await?;
    let offer = a.command(Command::Offer, String::new())?;
    let answer = b.command(Command::Remote, offer.as_str().unwrap().into())?;
    a.command(Command::Answer, answer.as_str().unwrap().into())?;
    Ok((a, b))
}

async fn advance(a: &mut Peer, b: &mut Peer) -> Result<()> {
    let mut buf = [0; 65536];
    for peer in [a, b] {
        while let Ok((n, addr)) = peer.socket.try_recv_from(&mut buf) {
            peer.receive(&buf[..n], addr)?;
            peer.drain().await?;
        }
        let now = Instant::now();
        if peer.pc.poll_timeout().is_some_and(|t| t <= now) {
            peer.pc.handle_timeout(now)?;
        }
        peer.media(now)?;
        peer.drain().await?;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    Ok(())
}

#[tokio::test]
async fn simultaneous_rids() -> Result<()> {
    let (mut a, mut b) = pair("send_layers", "receive_layers").await?;
    ensure!(a.simulcast);
    tokio::time::timeout(Duration::from_secs(10), async {
        while b.video_packets < 75 {
            advance(&mut a, &mut b).await?;
        }
        for (rid, ssrc) in [("low", 2001), ("mid", 2002), ("high", 2003)] {
            ensure!(b.rids.get(rid) == Some(&ssrc) && b.sources[&ssrc] >= 25);
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn exact_rtp_echo() -> Result<()> {
    let (mut a, mut b) = pair("exact_echo", "reflect_browser").await?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while a.video_packets < 5 {
            advance(&mut a, &mut b).await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn sender_feedback_filter() -> Result<()> {
    use rtcp::{
        payload_feedbacks::picture_loss_indication::PictureLossIndication,
        receiver_report::ReceiverReport, reception_report::ReceptionReport,
    };
    let (mut a, mut b) = pair("feedback", "rtcp_rtc").await?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while b.video_packets < 2 {
            advance(&mut a, &mut b).await?;
        }
        let id = *b.receivers.values().next().unwrap();
        for expected in 1..=2 {
            let mut rx = b.pc.rtp_receiver(id).unwrap();
            rx.write_rtcp(
                Instant::now(),
                vec![
                    Box::new(
                        ReceiverReport::default()
                            .with_ssrc(1234)
                            .with_reports(vec![ReceptionReport::default().with_ssrc(1001)]),
                    ),
                    Box::new(
                        PictureLossIndication::default()
                            .with_sender_ssrc(1234)
                            .with_media_ssrc(1001),
                    ),
                ],
            )?;
            while a.rtcp < expected {
                advance(&mut a, &mut b).await?;
            }
        }
        ensure!(a.rtcp == 2 && a.reports.lock().unwrap().requests == 2);
        Ok(())
    })
    .await?
}
