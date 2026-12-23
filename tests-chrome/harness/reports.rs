//! Observe plaintext packets on the interceptor belt. Only packets explicitly
//! marked by the last interceptor should surface through poll_read().
use rtc::{
    interceptor::{
        Attribute, Interceptor, Packet, StreamInfo, TaggedInterceptorEvent, TaggedPacket,
    },
    sansio::Protocol,
    shared::error::Error,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Default, Debug)]
pub struct Reports {
    pub sr: usize,
    pub rr: usize,
    pub inbound_sr: usize,
    pub requests: usize,
    /// Sequence numbers that came back after they were lost, for `loss_browser`.
    pub recovered: HashSet<u16>,
    /// Requests for lost packets, and those for packets that were back already.
    pub nacks: usize,
    pub late_nacks: usize,
    /// The loss in the last report rtc sent, by SSRC.
    pub reported_lost: HashMap<u32, i32>,
}

pub fn keyframe(pkt: &dyn rtcp::Packet) -> bool {
    pkt.as_any()
        .is::<rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication>()
        || pkt
            .as_any()
            .is::<rtcp::payload_feedbacks::full_intra_request::FullIntraRequest>()
}

#[derive(Default)]
pub struct Observer {
    pub counts: Arc<Mutex<Reports>>,
    pub deliver: bool,
    pub requests_only: bool,
    pub read: VecDeque<TaggedPacket>,
    pub write: VecDeque<TaggedPacket>,
}

impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent> for Observer {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = TaggedInterceptorEvent;
    type Error = Error;
    type Time = Instant;
    fn handle_read(&mut self, mut msg: TaggedPacket) -> Result<(), Error> {
        if let Packet::Rtcp(packets) = &mut msg.message.packet {
            let mut counts = self.counts.lock().unwrap();
            for pkt in packets.iter() {
                if pkt.as_any().is::<rtcp::sender_report::SenderReport>() {
                    counts.inbound_sr += 1;
                }
                if keyframe(pkt.as_ref()) {
                    counts.requests += 1;
                }
            }
            if self.requests_only {
                packets.retain(|p| keyframe(p.as_ref()));
                if packets.is_empty() {
                    return Ok(());
                }
            }
            if self.deliver {
                msg.message.add(Attribute::DeliverToApplication);
            }
        }
        self.read.push_back(msg);
        Ok(())
    }
    fn poll_read(&mut self) -> Option<Self::Rout> {
        self.read.pop_front()
    }
    fn handle_write(&mut self, msg: TaggedPacket) -> Result<(), Error> {
        if let Packet::Rtcp(packets) = &msg.message.packet {
            let mut counts = self.counts.lock().unwrap();
            for pkt in packets {
                if let Some(sr) = pkt
                    .as_any()
                    .downcast_ref::<rtcp::sender_report::SenderReport>()
                    && sr.ssrc == 1001
                    && sr.packet_count > 0
                {
                    counts.sr += 1;
                }
                if let Some(rr) = pkt
                    .as_any()
                    .downcast_ref::<rtcp::receiver_report::ReceiverReport>()
                    && !rr.reports.is_empty()
                {
                    counts.rr += 1;
                    for report in &rr.reports {
                        counts.reported_lost.insert(report.ssrc, report.total_lost);
                    }
                }
                if let Some(nack) = pkt
                    .as_any()
                    .downcast_ref::<rtcp::transport_feedbacks::transport_layer_nack::TransportLayerNack>()
                {
                    for number in nack.nacks.iter().flat_map(|pair| pair.packet_list()) {
                        counts.nacks += 1;
                        counts.late_nacks += usize::from(counts.recovered.contains(&number));
                    }
                }
            }
        }
        self.write.push_back(msg);
        Ok(())
    }
    fn poll_write(&mut self) -> Option<Self::Wout> {
        self.write.pop_front()
    }
    fn handle_timeout(&mut self, _: Instant) -> Result<(), Error> {
        Ok(())
    }
    fn poll_timeout(&mut self) -> Option<Instant> {
        None
    }
}
impl Interceptor for Observer {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_remote_stream(&mut self, _: &StreamInfo) {}
}
