//! One data channel over an SCTP stream.
//!
//! A [`DataChannel`](crate::data_channel::DataChannel) is opened either by the DCEP handshake (`DATA_CHANNEL_OPEN`, then
//! `DATA_CHANNEL_ACK`) or out of band when [`DataChannelConfig::negotiated`](crate::data_channel::DataChannelConfig::negotiated) is set and both
//! sides already agreed the stream id through signalling.
//!
//! The reliability the channel is opened with maps onto SCTP send parameters:
//! [`get_reliability_params`](crate::data_channel::DataChannel::get_reliability_params) turns a
//! [`ChannelType`](crate::message::message_channel_open::ChannelType) into the ordered flag and
//! partial-reliability setting SCTP needs, and
//! [`get_channel_type_and_reliability_parameter`](crate::data_channel::DataChannel::get_channel_type_and_reliability_parameter)
//! goes the other way from the W3C `maxPacketLifeTime`/`maxRetransmits` pair.
#[cfg(test)]
mod data_channel_test;

use crate::message::{message_channel_ack::*, message_channel_open::*, *};
use bytes::{Buf, BytesMut};
use log::debug;
use sctp::{PayloadProtocolIdentifier, ReliabilityType};
use shared::error::{Error, Result};
use shared::marshal::*;
use std::collections::VecDeque;

const RECEIVE_MTU: usize = 8192;

/// DataChannelConfig is used to configure the data channel.
#[derive(Eq, PartialEq, Default, Clone, Debug)]
#[non_exhaustive]
pub struct DataChannelConfig {
    /// The reliability and ordering guarantees to request.
    pub channel_type: ChannelType,
    /// Whether the channel was negotiated out of band.
    ///
    /// When `true` no DCEP `DATA_CHANNEL_OPEN` is sent — both sides are assumed to have agreed
    /// the stream id and parameters through signalling instead.
    pub negotiated: bool,
    /// The channel's relative priority; see the `CHANNEL_PRIORITY_*` constants.
    pub priority: u16,
    /// The retransmission count or message lifetime, interpreted according to
    /// [`Self::channel_type`].
    pub reliability_parameter: u32,
    /// The channel label, used to distinguish channels on the same association.
    pub label: String,
    /// The subprotocol name, or empty if none.
    pub protocol: String,
}

impl DataChannelConfig {
    /// Sets [`channel_type`](Self::channel_type).
    pub fn with_channel_type(mut self, channel_type: ChannelType) -> Self {
        self.channel_type = channel_type;
        self
    }

    /// Sets [`negotiated`](Self::negotiated).
    pub fn with_negotiated(mut self, negotiated: bool) -> Self {
        self.negotiated = negotiated;
        self
    }

    /// Sets [`priority`](Self::priority).
    pub fn with_priority(mut self, priority: u16) -> Self {
        self.priority = priority;
        self
    }

    /// Sets [`reliability_parameter`](Self::reliability_parameter).
    pub fn with_reliability_parameter(mut self, reliability_parameter: u32) -> Self {
        self.reliability_parameter = reliability_parameter;
        self
    }

    /// Sets [`label`](Self::label).
    pub fn with_label(mut self, label: String) -> Self {
        self.label = label;
        self
    }

    /// Sets [`protocol`](Self::protocol).
    pub fn with_protocol(mut self, protocol: String) -> Self {
        self.protocol = protocol;
        self
    }
}

/// DataChannelMessage is used to data sent over SCTP
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct DataChannelMessage {
    /// Identifies the SCTP association this message belongs to.
    pub association_handle: usize,
    /// The SCTP stream the message arrived on or should be sent on.
    pub stream_id: u16,
    /// The payload protocol identifier, which distinguishes DCEP control messages from string
    /// and binary user data.
    pub ppi: PayloadProtocolIdentifier,
    /// The message bytes.
    pub payload: BytesMut,

    /// Marks a `DATA_CHANNEL_OPEN` that belongs to an out-of-band *negotiated*
    /// channel (W3C WebRTC `RTCDataChannelInit.negotiated`). Such a message is
    /// only used to open and configure the local SCTP stream and must not be
    /// transmitted to the peer, which already created its own channel with the
    /// pre-agreed stream id. Ignored for every other message.
    pub negotiated: bool,
}

impl DataChannelMessage {
    /// Sets [`association_handle`](Self::association_handle).
    pub fn with_association_handle(mut self, association_handle: usize) -> Self {
        self.association_handle = association_handle;
        self
    }

    /// Sets [`stream_id`](Self::stream_id).
    pub fn with_stream_id(mut self, stream_id: u16) -> Self {
        self.stream_id = stream_id;
        self
    }

    /// Sets [`ppi`](Self::ppi).
    pub fn with_ppi(mut self, ppi: PayloadProtocolIdentifier) -> Self {
        self.ppi = ppi;
        self
    }

    /// Sets [`payload`](Self::payload).
    pub fn with_payload(mut self, payload: BytesMut) -> Self {
        self.payload = payload;
        self
    }

    /// Sets [`negotiated`](Self::negotiated).
    pub fn with_negotiated(mut self, negotiated: bool) -> Self {
        self.negotiated = negotiated;
        self
    }
}

/// What a [`DataChannel`] asks of the SCTP association, in the order in which it is to be done.
///
/// [`DataChannel`] returns it from `poll_write`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum DataChannelOutput {
    /// Send the message on its stream.
    ///
    /// A `DATA_CHANNEL_OPEN` also opens the stream, and is not sent if
    /// [`negotiated`](DataChannelMessage::negotiated) is set.
    Message(DataChannelMessage),
    /// Reset the outgoing stream, which closes the channel (RFC 8831 section 6.7).
    #[non_exhaustive]
    Close {
        /// The association of the stream.
        association_handle: usize,
        /// The stream to reset.
        stream_id: u16,
    },
    /// Set a threshold for the bytes that the stream buffers.
    #[non_exhaustive]
    Threshold {
        /// The association of the stream.
        association_handle: usize,
        /// The stream that buffers.
        stream_id: u16,
        /// The threshold to set.
        threshold: BufferedAmountThreshold,
    },
}

impl DataChannelOutput {
    /// The association and the stream it is for.
    pub fn stream(&self) -> (usize, u16) {
        match self {
            Self::Message(message) => (message.association_handle, message.stream_id),
            Self::Close {
                association_handle,
                stream_id,
            }
            | Self::Threshold {
                association_handle,
                stream_id,
                ..
            } => (*association_handle, *stream_id),
        }
    }
}

/// A threshold for the bytes that a stream buffers.
#[derive(Eq, PartialEq, Copy, Clone, Debug)]
#[non_exhaustive]
pub enum BufferedAmountThreshold {
    /// Report when the buffered amount falls to this number of bytes or below.
    Low(u32),
    /// Report when the buffered amount rises above this number of bytes.
    High(u32),
}

/// DataChannel represents a data channel
#[derive(Debug, Default, Clone)]
pub struct DataChannel {
    config: DataChannelConfig,
    association_handle: usize,
    stream_id: u16,

    read_outs: VecDeque<DataChannelMessage>,
    write_outs: VecDeque<DataChannelOutput>,

    /// Whether the DCEP handshake for this channel has completed.
    handshake_complete: bool,

    // stats
    messages_sent: usize,
    messages_received: usize,
    bytes_sent: usize,
    bytes_received: usize,
}

impl DataChannel {
    fn new(config: DataChannelConfig, association_handle: usize, stream_id: u16) -> Self {
        Self {
            config,
            association_handle,
            stream_id,
            read_outs: VecDeque::new(),
            write_outs: VecDeque::new(),
            ..Default::default()
        }
    }

    /// Dial opens a data channels over SCTP
    pub fn dial(
        config: DataChannelConfig,
        association_handle: usize,
        stream_id: u16,
    ) -> Result<Self> {
        let mut data_channel = DataChannel::new(config.clone(), association_handle, stream_id);

        // Both in-band and out-of-band (negotiated) channels emit a
        // DATA_CHANNEL_OPEN so the underlying SCTP stream gets opened and its
        // reliability parameters configured (the Channel Type / Reliability
        // Parameter mapping in RFC 8832 section 5.1). For a negotiated channel
        // the message is flagged so the transport opens the stream locally
        // without sending the DCEP handshake to the peer; that suppression is
        // required by the W3C WebRTC `negotiated` semantics, not by DCEP.
        let msg = Message::DataChannelOpen(DataChannelOpen {
            channel_type: config.channel_type,
            priority: config.priority,
            reliability_parameter: config.reliability_parameter,
            label: config.label.bytes().collect(),
            protocol: config.protocol.bytes().collect(),
        })
        .marshal()?;

        data_channel
            .write_outs
            .push_back(DataChannelOutput::Message(DataChannelMessage {
                association_handle,
                stream_id,
                ppi: PayloadProtocolIdentifier::Dcep,
                payload: msg,
                negotiated: config.negotiated,
            }));

        // Out-of-band `negotiated` channels have no handshake, so they are
        // handshake-complete immediately. In-band channels stay incomplete until
        // `handle_dcep` processes the peer's `DATA_CHANNEL_ACK`.
        data_channel.handshake_complete = config.negotiated;

        Ok(data_channel)
    }

    /// Accept is used to accept incoming data channels over SCTP
    pub fn accept(
        mut config: DataChannelConfig,
        association_handle: usize,
        stream_id: u16,
        ppi: PayloadProtocolIdentifier,
        buf: &[u8],
    ) -> Result<Self> {
        if ppi != PayloadProtocolIdentifier::Dcep {
            return Err(Error::InvalidPayloadProtocolIdentifier(ppi as u8));
        }

        let mut read_buf = buf;
        let msg = Message::unmarshal(&mut read_buf)?;

        if let Message::DataChannelOpen(dco) = msg {
            config.channel_type = dco.channel_type;
            config.priority = dco.priority;
            config.reliability_parameter = dco.reliability_parameter;
            config.label = String::from_utf8(dco.label)?;
            config.protocol = String::from_utf8(dco.protocol)?;
        } else {
            return Err(Error::InvalidMessageType(msg.message_type() as u8));
        };

        let mut data_channel = DataChannel::new(config, association_handle, stream_id);

        data_channel.write_data_channel_ack()?;

        // The remote side's OPEN has been processed and the ACK is written out,
        // so the handshake is complete.
        data_channel.handshake_complete = true;

        Ok(data_channel)
    }

    /// MessagesSent returns the number of messages sent
    pub fn messages_sent(&self) -> usize {
        self.messages_sent
    }

    /// MessagesReceived returns the number of messages received
    pub fn messages_received(&self) -> usize {
        self.messages_received
    }

    /// BytesSent returns the number of bytes sent
    pub fn bytes_sent(&self) -> usize {
        self.bytes_sent
    }

    /// BytesReceived returns the number of bytes received
    pub fn bytes_received(&self) -> usize {
        self.bytes_received
    }

    /// association_handle returns the association handle
    pub fn association_handle(&self) -> usize {
        self.association_handle
    }

    /// StreamIdentifier returns the Stream identifier associated to the stream.
    pub fn stream_identifier(&self) -> u16 {
        self.stream_id
    }

    /// The configuration this channel was opened with.
    pub fn config(&self) -> &DataChannelConfig {
        &self.config
    }

    /// Whether the DCEP handshake for this channel has completed.
    ///
    /// For a locally-created in-band channel this becomes `true` only when the peer's
    /// `DATA_CHANNEL_ACK` is received; for a remote channel it is `true` from `accept()`;
    /// for an out-of-band `negotiated` channel it is `true` from `dial()`.
    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    fn handle_dcep<B>(&mut self, data: &mut B) -> Result<()>
    where
        B: Buf,
    {
        let msg = Message::unmarshal(data)?;

        match msg {
            Message::DataChannelOpen(_) => {
                // Note: DATA_CHANNEL_OPEN message is handled inside Server() method.
                // Therefore, the message will not reach here.
                debug!("Received DATA_CHANNEL_OPEN");
                self.write_data_channel_ack()?;
            }
            Message::DataChannelAck(_) => {
                debug!("Received DATA_CHANNEL_ACK");
                // The initiator's DCEP handshake is complete.
                self.handshake_complete = true;
            }
        };

        Ok(())
    }

    fn write_data_channel_ack(&mut self) -> Result<()> {
        let ack = Message::DataChannelAck(DataChannelAck {}).marshal()?;
        self.write_outs
            .push_back(DataChannelOutput::Message(DataChannelMessage {
                association_handle: self.association_handle,
                stream_id: self.stream_id,
                ppi: PayloadProtocolIdentifier::Dcep,
                payload: ack,
                negotiated: false,
            }));
        Ok(())
    }

    fn write_threshold(&mut self, threshold: BufferedAmountThreshold) {
        self.write_outs.push_back(DataChannelOutput::Threshold {
            association_handle: self.association_handle,
            stream_id: self.stream_id,
            threshold,
        });
    }

    /// SetBufferedAmountHighThreshold is used to update the threshold.
    /// See BufferedAmountHighThreshold().
    pub fn set_buffered_amount_high_threshold(&mut self, threshold: u32) {
        self.write_threshold(BufferedAmountThreshold::High(threshold));
    }

    /// SetBufferedAmountLowThreshold is used to update the threshold.
    /// See BufferedAmountLowThreshold().
    pub fn set_buffered_amount_low_threshold(&mut self, threshold: u32) {
        self.write_threshold(BufferedAmountThreshold::Low(threshold));
    }

    /*
    /// OnBufferedAmountLow sets the callback handler which would be called when the
    /// number of bytes of outgoing data buffered is lower than the threshold.
    pub fn on_buffered_amount_low(&self, f: OnBufferedAmountLowFn) {
        self.stream.on_buffered_amount_low(f)
    }*/

    /// Decomposes a [`ChannelType`] into the SCTP send parameters it implies.
    ///
    /// Returns whether delivery is unordered, together with the reliability type and value SCTP
    /// needs for partial reliability.
    pub fn get_reliability_params(channel_type: ChannelType) -> (bool, ReliabilityType) {
        match channel_type {
            ChannelType::Reliable => (false, ReliabilityType::Reliable),
            ChannelType::ReliableUnordered => (true, ReliabilityType::Reliable),
            ChannelType::PartialReliableRexmit => (false, ReliabilityType::Rexmit),
            ChannelType::PartialReliableRexmitUnordered => (true, ReliabilityType::Rexmit),
            ChannelType::PartialReliableTimed => (false, ReliabilityType::Timed),
            ChannelType::PartialReliableTimedUnordered => (true, ReliabilityType::Timed),
        }
    }

    /// Derives the [`ChannelType`] and reliability parameter from the `maxPacketLifeTime` /
    /// `maxRetransmits` pair the W3C API exposes.
    ///
    /// The two are mutually exclusive; supplying neither yields a fully reliable channel.
    pub fn get_channel_type_and_reliability_parameter(
        ordered: bool,
        max_retransmits: Option<u16>,
        max_packet_life_time: Option<u16>,
    ) -> (ChannelType, u32) {
        let channel_type;
        let reliability_parameter;

        match (max_retransmits, max_packet_life_time) {
            (None, None) => {
                reliability_parameter = 0u32;
                if ordered {
                    channel_type = ChannelType::Reliable;
                } else {
                    channel_type = ChannelType::ReliableUnordered;
                }
            }

            (Some(max_retransmits), _) => {
                reliability_parameter = max_retransmits as u32;
                if ordered {
                    channel_type = ChannelType::PartialReliableRexmit;
                } else {
                    channel_type = ChannelType::PartialReliableRexmitUnordered;
                }
            }

            (None, Some(max_packet_lifetime)) => {
                reliability_parameter = max_packet_lifetime as u32;
                if ordered {
                    channel_type = ChannelType::PartialReliableTimed;
                } else {
                    channel_type = ChannelType::PartialReliableTimedUnordered;
                }
            }
        }

        (channel_type, reliability_parameter)
    }

    /// Builds the payload protocol identifier and payload for a user message.
    ///
    /// Empty messages get their own identifiers (`StringEmpty`/`BinaryEmpty`) because SCTP
    /// cannot carry a zero-length payload.
    pub fn get_data_channel_message(is_string: bool, data: BytesMut) -> DataChannelMessage {
        // https://tools.ietf.org/html/draft-ietf-rtcweb-data-channel-12#section-6.6
        // SCTP does not support the sending of empty user messages.  Therefore,
        // if an empty message has to be sent, the appropriate PPID (WebRTC
        // String Empty or WebRTC Binary Empty) is used and the SCTP user
        // message of one zero byte is sent.  When receiving an SCTP user
        // message with one of these PPIDs, the receiver MUST ignore the SCTP
        // user message and process it as an empty message.
        let ppi = match (is_string, data.len()) {
            (false, 0) => PayloadProtocolIdentifier::BinaryEmpty,
            (false, _) => PayloadProtocolIdentifier::Binary,
            (true, 0) => PayloadProtocolIdentifier::StringEmpty,
            (true, _) => PayloadProtocolIdentifier::String,
        };

        if data.is_empty() {
            DataChannelMessage {
                ppi,
                payload: BytesMut::from(&[0][..]),
                ..Default::default()
            }
        } else {
            DataChannelMessage {
                ppi,
                payload: data,
                ..Default::default()
            }
        }
    }
}

impl sansio::Protocol<DataChannelMessage, DataChannelMessage, ()> for DataChannel {
    type Rout = DataChannelMessage;
    type Wout = DataChannelOutput;
    type Eout = ();
    type Error = Error;
    type Time = ();

    /// ReadDataChannel reads a packet of len(p) bytes. It returns the number of bytes read and
    /// `true` if the data read is a string.
    fn handle_read(&mut self, msg: DataChannelMessage) -> Result<()> {
        self.messages_received += 1;
        self.bytes_received += msg.payload.len();

        if msg.ppi == PayloadProtocolIdentifier::Dcep {
            let mut data_buf = &msg.payload[..];
            self.handle_dcep(&mut data_buf)
        } else {
            self.read_outs.push_back(msg);
            Ok(())
        }
    }

    fn poll_read(&mut self) -> Option<DataChannelMessage> {
        self.read_outs.pop_front()
    }

    /// handle_write writes len(p) bytes from p
    fn handle_write(&mut self, mut msg: DataChannelMessage) -> Result<()> {
        self.messages_sent += 1;
        self.bytes_sent += msg.payload.len();

        msg.association_handle = self.association_handle;
        msg.stream_id = self.stream_id;
        self.write_outs.push_back(DataChannelOutput::Message(msg));

        Ok(())
    }

    /// Returns what to do on the SCTP association next
    fn poll_write(&mut self) -> Option<DataChannelOutput> {
        self.write_outs.pop_front()
    }

    /// Close closes the DataChannel and the underlying SCTP stream.
    fn close(&mut self, _now: ()) -> Result<()> {
        // https://tools.ietf.org/html/draft-ietf-rtcweb-data-channel-13#section-6.7
        // Closing of a data channel MUST be signaled by resetting the
        // corresponding outgoing streams [RFC6525].  This means that if one
        // side decides to close the data channel, it resets the corresponding
        // outgoing stream.  When the peer sees that an incoming stream was
        // reset, it also resets its corresponding outgoing stream.  Once this
        // is completed, the data channel is closed.  Resetting a stream sets
        // the Stream Sequence Numbers (SSNs) of the stream back to 'zero' with
        // a corresponding notification to the application layer that the reset
        // has been performed.  Streams are available for reuse after a reset
        // has been performed.
        // Closing resets the handshake-complete flag.
        self.handshake_complete = false;
        self.write_outs.push_back(DataChannelOutput::Close {
            association_handle: self.association_handle,
            stream_id: self.stream_id,
        });
        Ok(())
    }
}
