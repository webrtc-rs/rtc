use anyhow::{Result, ensure};
use rtc::{
    media::io::{
        Writer,
        ivf_reader::{IVFFileHeader, IVFReader},
        ivf_writer::IVFWriter,
        ogg_reader::OggReader,
        ogg_writer::OggWriter,
    },
    rtp::{
        Packet,
        packetizer::{Packetizer, new_packetizer},
        sequence::new_random_sequencer,
    },
    rtp_transceiver::rtp_sender::RTCRtpCodec,
};
use std::{
    fs::File,
    io::BufReader,
    path::{Path, PathBuf},
    time::Instant,
};

pub struct Playback {
    video: IVFReader<BufReader<File>>,
    audio: OggReader<BufReader<File>>,
    packetizer: Box<dyn Packetizer>,
    samples: u32,
    next_frame: u32,
}

impl Playback {
    pub fn new() -> Result<Self> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/test-data");
        let (video, h) = IVFReader::new(BufReader::new(File::open(dir.join("output_vp8.ivf"))?))?;
        let (mut audio, _) =
            OggReader::new(BufReader::new(File::open(dir.join("output.ogg"))?), true)?;
        audio.parse_next_page()?; // OpusTags
        let codec = RTCRtpCodec {
            mime_type: "video/VP8".into(),
            clock_rate: 90000,
            ..Default::default()
        };
        let packetizer = Box::new(new_packetizer(
            Instant::now(),
            1200,
            96,
            1001,
            codec.payloader()?,
            Box::new(new_random_sequencer()),
            90000,
        ));
        Ok(Self {
            video,
            audio,
            packetizer,
            samples: 90000 * h.timebase_numerator / h.timebase_denominator,
            next_frame: 0,
        })
    }

    pub fn packets(&mut self, now: Instant, tick: u32, video: bool) -> Result<Vec<Packet>> {
        if video {
            if tick * 1800 < self.next_frame {
                return Ok(vec![]);
            }
            let (frame, _) = self.video.parse_next_frame()?;
            self.next_frame += self.samples;
            Ok(self
                .packetizer
                .packetize(now, &frame.freeze(), self.samples)?)
        } else {
            let (data, _) = self.audio.parse_next_page()?;
            let mut packet = Packet::default();
            packet.header.version = 2;
            packet.header.sequence_number = tick as u16;
            packet.header.timestamp = tick * 960;
            packet.header.ssrc = 1002;
            packet.payload = data.freeze();
            Ok(vec![packet])
        }
    }
}

pub struct Recording {
    dir: PathBuf,
    video: IVFWriter<File>,
    audio: OggWriter<File>,
}

impl Recording {
    pub fn new(dir: &Path) -> Result<Self> {
        let header = IVFFileHeader {
            signature: *b"DKIF",
            header_size: 32,
            four_cc: *b"VP80",
            width: 640,
            height: 360,
            timebase_numerator: 1,
            timebase_denominator: 30,
            ..Default::default()
        };
        Ok(Self {
            dir: dir.to_owned(),
            video: IVFWriter::new(File::create(dir.join("record.ivf"))?, &header)?,
            audio: OggWriter::new(File::create(dir.join("record.ogg"))?, 48000, 2)?,
        })
    }

    pub fn push(&mut self, video: bool, p: &Packet) -> Result<()> {
        if video {
            self.video.write_rtp(p)?;
        } else {
            self.audio.write_rtp(p)?;
        }
        Ok(())
    }

    pub fn check(mut self) -> Result<()> {
        self.video.close()?;
        self.audio.close()?;
        let (mut video, h) = IVFReader::new(File::open(self.dir.join("record.ivf"))?)?;
        ensure!(h.four_cc == *b"VP80");
        let (first, _) = video.parse_next_frame()?;
        ensure!(
            first.get(3..6) == Some(&[0x9d, 1, 0x2a][..]),
            "missing VP8 keyframe"
        );
        ensure!(!video.parse_next_frame()?.0.is_empty());
        let (mut audio, _) = OggReader::new(File::open(self.dir.join("record.ogg"))?, true)?;
        audio.parse_next_page()?;
        let mut last = 0;
        for _ in 0..20 {
            let (data, h) = audio.parse_next_page()?;
            ensure!(!data.is_empty() && h.granule_position >= last);
            last = h.granule_position;
        }
        ensure!(last > 0);
        Ok(())
    }
}
