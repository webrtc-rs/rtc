use bytes::{BufMut, Bytes, BytesMut};

/// Reads a size and the number of bytes that it takes: at most 8, for a value of at most 32 bits.
/// Anything else gives `(0, 0)`.
/// Reference: <https://aomediacodec.github.io/av1-spec/#leb128>
pub fn read_leb128(bytes: &Bytes) -> (u32, usize) {
    let mut value = 0;
    for (i, byte) in bytes.iter().take(8).enumerate() {
        value |= u64::from(byte & 0b_0111_1111) << (7 * i);
        if byte & 0b_1000_0000 == 0 {
            return u32::try_from(value).map_or((0, 0), |value| (value, i + 1));
        }
    }
    (0, 0)
}

pub fn leb128_size(value: u32) -> usize {
    let mut size = 0;
    let mut value = value;
    while value >= 0b_1000_0000 {
        size += 1;
        value >>= 7;
    }
    size + 1
}

pub trait BytesMutExt {
    fn put_leb128(&mut self, n: u32);
}

impl BytesMutExt for BytesMut {
    /// Appends `n` to the buffer using unsigned LEB128 variable-length encoding,
    /// as required by the AV1 bitstream/RTP OBU size fields. Each output byte
    /// carries 7 bits of the value in its low bits; bit 7 is a continuation flag
    /// that is set on every byte except the last.
    fn put_leb128(&mut self, mut n: u32) {
        loop {
            let byte = (n & 0b_0111_1111) as u8;
            n >>= 7;
            if n == 0 {
                self.put_u8(byte);
                return;
            }
            self.put_u8(byte | 0b_1000_0000);
        }
    }
}
