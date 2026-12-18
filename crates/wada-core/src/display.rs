//! Wada display v1. Both ends use the same state machine. A wire or I/O
//! error is terminal for the stream. No decoded data is executable.
use std::io::{self, Read, Write};

use thiserror::Error;

#[cfg(test)]
mod tests;
mod wire;

pub const PORT: u32 = 0x5741_4441;
pub const MAX_RECTS: usize = 64;
pub const MAX_FRAME: usize = 20 + MAX_RECTS * 16 + 1920 * 1080 * 4;

#[derive(Debug, Error)]
pub enum Error {
    #[error("display I/O: {0}")]
    Io(#[from] io::Error),
    #[error("invalid display message: {0}")]
    Invalid(&'static str),
}

use Error::Invalid;
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    pub hz: u32,
}

impl Mode {
    fn validate(self) -> Result<()> {
        if !(320..=1920).contains(&self.width)
            || !(200..=1080).contains(&self.height)
            || !(1..=60).contains(&self.hz)
        {
            return Err(Invalid("output mode"));
        }
        Ok(())
    }

    pub fn screen(self) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    pub sequence: u64,
    pub base: u64,
    pub rects: Vec<Rect>,
    pub pixels: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Message {
    Hello(Mode),
    Ready(Mode),
    Frame(Frame),
    Ack(u64),
    Resize(Mode),
    Configured(Mode),
    Visibility(bool),
    Refresh(u64),
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Viewer,
    Guest,
}

/// There is exactly one output, one pending resize and one unit of credit.
/// Controls that affect an outstanding frame precede its Ack/Refresh.
#[derive(Debug, Clone)]
pub struct Session {
    side: Side,
    generation: u64,
    mode: Option<Mode>,
    requested: Option<Mode>,
    last: u64,
    outstanding: bool,
    full: bool,
    visible: bool,
    closed: bool,
}

impl Session {
    pub fn new(side: Side) -> Self {
        Self {
            side,
            generation: 0,
            mode: None,
            requested: None,
            last: 0,
            outstanding: false,
            full: true,
            visible: true,
            closed: false,
        }
    }

    pub fn mode(&self) -> Option<Mode> {
        self.mode
    }

    /// Sequence and required base for the next capture, if credit is available.
    pub fn credit(&self) -> Option<(u64, u64)> {
        if self.closed
            || self.outstanding
            || !self.visible
            || self.requested.is_some()
            || self.mode.is_none()
        {
            return None;
        }
        Some((
            self.last.checked_add(1)?,
            if self.full { 0 } else { self.last },
        ))
    }

    pub fn send(&mut self, sink: &mut impl Write, msg: &Message) -> Result<()> {
        let kind = msg.kind();
        let generation = self.generation_for(kind, self.side)?;
        let mut next = self.clone();
        next.apply(msg, generation)?;
        wire::write(sink, msg, generation)?;
        *self = next;
        Ok(())
    }

    pub fn receive(&mut self, source: &mut impl Read) -> Result<Message> {
        let peer = match self.side {
            Side::Viewer => Side::Guest,
            Side::Guest => Side::Viewer,
        };
        let (kind, len, generation) = wire::header(source)?;
        if generation != self.generation_for(kind, peer)? {
            return Err(Invalid("generation"));
        }
        let msg = wire::read(source, kind, len, self)?;
        self.apply(&msg, generation)?;
        Ok(msg)
    }

    // Reject direction and state errors before reading any payload.
    fn generation_for(&self, kind: wire::Kind, side: Side) -> Result<u64> {
        use wire::Kind::*;
        let running = self.mode.is_some();
        let viewer = side == Side::Viewer;
        let allowed = match kind {
            Hello => viewer && !running && self.requested.is_none(),
            Ready => !viewer && !running && self.requested.is_some(),
            Frame => !viewer && self.credit().is_some(),
            Ack => viewer && self.outstanding && self.visible,
            Refresh => viewer && self.outstanding,
            Resize => viewer && running && self.requested.is_none() && self.visible,
            Configured => !viewer && running && self.requested.is_some() && !self.outstanding,
            Visibility => viewer && running && !(!self.visible && self.outstanding),
            Close => true,
        };
        if self.closed || !allowed {
            return Err(Invalid("direction or state"));
        }
        if matches!(kind, Ready | Configured) {
            self.generation
                .checked_add(1)
                .ok_or(Invalid("generation overflow"))
        } else {
            Ok(self.generation)
        }
    }

    fn apply(&mut self, msg: &Message, generation: u64) -> Result<()> {
        match msg {
            Message::Hello(mode) | Message::Resize(mode) => {
                mode.validate()?;
                self.requested = Some(*mode);
            }
            Message::Ready(mode) | Message::Configured(mode) => {
                if self.requested != Some(*mode) {
                    return Err(Invalid("unexpected configuration"));
                }
                self.mode = self.requested.take();
                self.generation = generation;
                self.last = 0;
                self.full = true;
            }
            Message::Frame(f) => {
                self.check_layout(f.sequence, f.base, &f.rects, f.pixels.len())?;
                if f.pixels.as_chunks::<4>().0.iter().any(|p| p[3] != 255) {
                    return Err(Invalid("non-opaque pixel"));
                }
                self.last = f.sequence;
                self.outstanding = true;
            }
            Message::Ack(seq) | Message::Refresh(seq) => {
                if *seq != self.last {
                    return Err(Invalid("wrong receipt"));
                }
                self.outstanding = false;
                self.full = matches!(msg, Message::Refresh(_));
            }
            Message::Visibility(visible) => {
                if *visible == self.visible {
                    return Err(Invalid("duplicate visibility"));
                }
                self.visible = *visible;
                self.full = true;
            }
            Message::Close => self.closed = true,
        }
        Ok(())
    }

    fn check_layout(&self, seq: u64, base: u64, rects: &[Rect], bytes: usize) -> Result<()> {
        let mode = self.mode.ok_or(Invalid("no mode"))?;
        let (next, expected) = self.credit().ok_or(Invalid("no credit"))?;
        if seq != next || (base != 0 && base != expected) {
            return Err(Invalid("sequence or base"));
        }
        if base == 0 && rects != [mode.screen()] {
            return Err(Invalid("incomplete full frame"));
        }
        if !(1..=MAX_RECTS).contains(&rects.len()) {
            return Err(Invalid("rectangle count"));
        }
        let mut total = 0;
        for (i, r) in rects.iter().enumerate() {
            if r.width == 0
                || r.height == 0
                || r.x >= mode.width
                || r.y >= mode.height
                || r.width > mode.width - r.x
                || r.height > mode.height - r.y
            {
                return Err(Invalid("rectangle bounds"));
            }
            // The subtraction checks above bound every endpoint by 1920×1080.
            for p in &rects[..i] {
                if p.x < r.x + r.width
                    && r.x < p.x + p.width
                    && p.y < r.y + r.height
                    && r.y < p.y + p.height
                {
                    return Err(Invalid("overlapping rectangles"));
                }
            }
            total += (r.width * r.height * 4) as usize;
        }
        if total != bytes {
            return Err(Invalid("pixel count"));
        }
        Ok(())
    }
}
