use bytes::BytesMut;

/// RTCDataChannelMessage represents a message received from the
/// data channel. IsString will be set to true if the incoming
/// message is of the string type. Otherwise, the message is of
/// a binary type.
#[derive(Default, Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct RTCDataChannelMessage {
    /// Whether the message is a text message (UTF-8 encoded string).
    pub is_string: bool,
    /// The payload data of the message.
    pub data: BytesMut,
}

impl RTCDataChannelMessage {
    /// Sets [`is_string`](Self::is_string).
    pub fn with_is_string(mut self, is_string: bool) -> Self {
        self.is_string = is_string;
        self
    }

    /// Sets [`data`](Self::data).
    pub fn with_data(mut self, data: BytesMut) -> Self {
        self.data = data;
        self
    }
}
