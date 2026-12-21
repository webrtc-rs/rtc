//! F02. Chrome sends all three RIDs but generally offers no receive RIDs, so
//! the example returns one continuous stream.
use crate::flows::{Input, fiddle_offer};
use anyhow::{Context, Result, ensure};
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
        eprintln!("CHROME_VARIANT layer-{rid}");
    }
    s.finish(&[]).await
}

example_test!(f02_browser, 110, browser());
