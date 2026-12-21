//! Media file fixtures and readers for the playback and recording examples:
//! Ogg pages, IVF frames and Annex B NAL units, read independently of the
//! file names the examples choose.
use anyhow::{Context, Result, ensure};
use std::path::Path;

/// One Ogg page.
#[derive(Debug, Clone)]
pub struct OggPage {
    pub serial: u32,
    pub granule: i64,
    pub flags: u8,
    pub sequence: u32,
    pub body: Vec<u8>,
}

/// Every complete page of an Ogg file; a torn trailing page is ignored.
pub fn ogg_pages(data: &[u8]) -> Vec<OggPage> {
    let mut pages = vec![];
    let mut at = 0;
    while at + 27 <= data.len() && &data[at..at + 4] == b"OggS" {
        let segments = data[at + 26] as usize;
        let Some(table) = data.get(at + 27..at + 27 + segments) else {
            break;
        };
        let size: usize = table.iter().map(|&b| b as usize).sum();
        let start = at + 27 + segments;
        let Some(body) = data.get(start..start + size) else {
            break;
        };
        pages.push(OggPage {
            flags: data[at + 5],
            granule: i64::from_le_bytes(data[at + 6..at + 14].try_into().unwrap()),
            serial: u32::from_le_bytes(data[at + 14..at + 18].try_into().unwrap()),
            sequence: u32::from_le_bytes(data[at + 18..at + 22].try_into().unwrap()),
            body: body.to_vec(),
        });
        at = start + size;
    }
    pages
}

/// Write the leading pages of an Ogg Opus file covering about `seconds`.
pub fn ogg_prefix(src: &Path, seconds: f64, dst: &Path) -> Result<()> {
    let data = std::fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    let mut at = 0;
    while at + 27 <= data.len() {
        let segments = data[at + 26] as usize;
        let size: usize = data[at + 27..at + 27 + segments]
            .iter()
            .map(|&b| b as usize)
            .sum();
        let granule = i64::from_le_bytes(data[at + 6..at + 14].try_into().unwrap());
        at += 27 + segments + size;
        if granule as f64 >= seconds * 48_000.0 {
            break;
        }
    }
    std::fs::write(dst, &data[..at])?;
    Ok(())
}

/// Checks a recorded Ogg Opus file: OpusHead and OpusTags first, then audio
/// pages whose granule positions only grow. Returns the duration in seconds.
pub fn check_ogg_opus(path: &Path) -> Result<f64> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let pages = ogg_pages(&data);
    ensure!(
        pages.len() >= 3,
        "{}: {} pages",
        path.display(),
        pages.len()
    );
    ensure!(
        pages[0].body.starts_with(b"OpusHead") && pages[0].flags & 2 != 0,
        "{}: first page is not a beginning OpusHead",
        path.display()
    );
    ensure!(
        pages[1].body.starts_with(b"OpusTags"),
        "{}: second page is not OpusTags",
        path.display()
    );
    // A clean close ends the stream. rtc-media's OggWriter does so by
    // writing the last page again with the end-of-stream flag and the same
    // sequence number (as Pion does); allow exactly that duplicate.
    let last = pages.last().unwrap();
    ensure!(
        last.flags & 4 != 0,
        "{}: no end-of-stream page",
        path.display()
    );
    let mut audio = &pages[2..];
    if let [.., a, b] = audio
        && a.sequence == b.sequence
        && a.body == b.body
        && b.flags & 4 != 0
    {
        audio = &audio[..audio.len() - 1];
    }
    ensure!(
        audio.windows(2).all(|w| w[0].granule <= w[1].granule)
            && audio.windows(2).all(|w| w[1].sequence == w[0].sequence + 1),
        "{}: granules or sequence numbers go backwards",
        path.display()
    );
    Ok(audio.last().unwrap().granule as f64 / 48_000.0)
}

/// An IVF header and its frames.
#[derive(Debug)]
pub struct Ivf {
    pub fourcc: [u8; 4],
    pub width: u16,
    pub height: u16,
    /// Frame payloads and timestamps, in file order.
    pub frames: Vec<(u64, Vec<u8>)>,
}

pub fn read_ivf(path: &Path) -> Result<Ivf> {
    let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        data.len() >= 32 && &data[..4] == b"DKIF",
        "{}: not IVF",
        path.display()
    );
    let header = u16::from_le_bytes([data[6], data[7]]) as usize;
    let mut frames = vec![];
    let mut at = header;
    while at + 12 <= data.len() {
        let size = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let ts = u64::from_le_bytes(data[at + 4..at + 12].try_into().unwrap());
        let Some(payload) = data.get(at + 12..at + 12 + size) else {
            break;
        };
        frames.push((ts, payload.to_vec()));
        at += 12 + size;
    }
    Ok(Ivf {
        fourcc: data[8..12].try_into().unwrap(),
        width: u16::from_le_bytes([data[12], data[13]]),
        height: u16::from_le_bytes([data[14], data[15]]),
        frames,
    })
}

/// Checks a recorded IVF file against the codec Chrome sent. Returns the
/// frame count and the dimensions of the first keyframe.
pub fn check_ivf(path: &Path, fourcc: &[u8; 4]) -> Result<(usize, Option<(u16, u16)>)> {
    let ivf = read_ivf(path)?;
    ensure!(
        &ivf.fourcc == fourcc,
        "{}: codec tag {:?}, expected {:?}",
        path.display(),
        String::from_utf8_lossy(&ivf.fourcc),
        String::from_utf8_lossy(fourcc)
    );
    ensure!(!ivf.frames.is_empty(), "{}: no frames", path.display());
    ensure!(
        ivf.frames.windows(2).all(|w| w[0].0 <= w[1].0),
        "{}: timestamps go backwards",
        path.display()
    );
    let first = &ivf.frames[0].1;
    let size = match fourcc {
        // VP8 keyframe: start code 9d 01 2a, then 14-bit width and height.
        b"VP80" => (first.len() >= 10 && first[0] & 1 == 0 && first[3..6] == [0x9d, 0x01, 0x2a])
            .then(|| {
                (
                    u16::from_le_bytes([first[6], first[7]]) & 0x3fff,
                    u16::from_le_bytes([first[8], first[9]]) & 0x3fff,
                )
            }),
        _ => None,
    };
    if fourcc == b"VP80" {
        ensure!(
            size.is_some(),
            "{}: first frame is not a keyframe",
            path.display()
        );
    }
    Ok((ivf.frames.len(), size))
}

/// NAL unit types of an Annex B stream, in order.
pub fn annexb_nal_types(data: &[u8], hevc: bool) -> Vec<u8> {
    let mut types = vec![];
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let h = data[i + 3];
            types.push(if hevc { (h >> 1) & 0x3f } else { h & 0x1f });
            i += 3;
        } else {
            i += 1;
        }
    }
    types
}

/// Writes `src` played `times` over as one IVF file, for streams that must
/// outlast a test.
pub fn ivf_repeat(src: &Path, times: usize, dst: &Path) -> Result<()> {
    let data = std::fs::read(src)?;
    let ivf = read_ivf(src)?;
    let header = u16::from_le_bytes([data[6], data[7]]) as usize;
    let mut out = data[..header].to_vec();
    let count = (ivf.frames.len() * times) as u32;
    out[24..28].copy_from_slice(&count.to_le_bytes());
    let span = ivf.frames.last().map_or(0, |f| f.0 + 1);
    for round in 0..times as u64 {
        for (ts, payload) in &ivf.frames {
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(ts + round * span).to_le_bytes());
            out.extend_from_slice(payload);
        }
    }
    std::fs::write(dst, out)?;
    Ok(())
}

/// The raw pages of the `index`th logical stream of an Ogg file, up to about
/// `seconds` of audio, for building single or chained playlists.
pub fn ogg_stream(src: &Path, index: usize, seconds: f64) -> Result<Vec<u8>> {
    let data = std::fs::read(src).with_context(|| format!("reading {}", src.display()))?;
    let mut serials = vec![];
    let mut out = vec![];
    let mut at = 0;
    while at + 27 <= data.len() && &data[at..at + 4] == b"OggS" {
        let segments = data[at + 26] as usize;
        let size: usize = data[at + 27..at + 27 + segments]
            .iter()
            .map(|&b| b as usize)
            .sum();
        let end = at + 27 + segments + size;
        let serial = u32::from_le_bytes(data[at + 14..at + 18].try_into().unwrap());
        let granule = i64::from_le_bytes(data[at + 6..at + 14].try_into().unwrap());
        if !serials.contains(&serial) {
            serials.push(serial);
        }
        if serials.iter().position(|&s| s == serial) == Some(index)
            && (granule as f64) < seconds * 48_000.0
        {
            out.extend_from_slice(&data[at..end]);
        }
        at = end;
    }
    ensure!(!out.is_empty(), "{}: no stream {index}", src.display());
    Ok(out)
}
