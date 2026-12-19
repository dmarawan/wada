//! Wada display v1. Both ends use the same state machine. A wire or I/O
//! error is terminal for the stream. No decoded data is executable.
use std::io::{self, Read, Write};

use thiserror::Error;

#[cfg(test)]
mod tests;
mod wire;

pub const PORT: u32 = 0x5741_4441;
pub const MAX_RECTS: usize = 64;
// Bound allocation by area so portrait and ultrawide modes share the
// same budget. The edge limit also bounds texture and row dimensions.
pub const MAX_EDGE: u32 = 8192;
pub const MAX_PIXELS: u32 = 3840 * 2160;
pub const MAX_HZ: u32 = 240;
pub const MAX_FRAME: usize = 20 + MAX_RECTS * 16 + MAX_PIXELS as usize * 4;
/// evdev key codes a keyboard can send. Buttons have their own range.
pub const KEYS: std::ops::RangeInclusive<u16> = 1..=0xff;
/// BTN_LEFT through BTN_TASK.
pub const BUTTONS: std::ops::RangeInclusive<u16> = 0x110..=0x117;
/// One wheel notch is 120, as on Windows. Allow fast spins, not floods.
pub const MAX_WHEEL: i32 = 120 * 100;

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
        if !(320..=MAX_EDGE).contains(&self.width)
            || !(200..=MAX_EDGE).contains(&self.height)
            || self.width * self.height > MAX_PIXELS
            || !(1..=MAX_HZ).contains(&self.hz)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Guest monotonic time. Only carried on calibrated connections.
    pub captured_ns: u64,
    pub sequence: u64,
    pub base: u64,
    pub rects: Vec<Rect>,
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Clock,
    ClockReply(u64),
    Hello(Mode),
    Ready(Mode),
    Frame(Frame),
    Ack(u64),
    Resize(Mode),
    Configured(Mode),
    Visibility(bool),
    Refresh(u64),
    Focus(bool),
    Key { code: u16, pressed: bool },
    Pointer { x: u32, y: u32 },
    Button { code: u16, pressed: bool },
    Wheel { horizontal: bool, value: i32 },
    Close,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Viewer,
    Guest,
}

/// There is exactly one output, one pending resize and one unit of credit.
/// A Resize can cross one frame the guest sent before reading it. Hiding
/// only happens while a frame is outstanding, so it never crosses one.
#[derive(Debug, Clone)]
pub struct Session {
    side: Side,
    samples: u8,
    clock_pending: bool,
    generation: u64,
    mode: Option<Mode>,
    requested: Option<Mode>,
    last: u64,
    outstanding: bool,
    full: bool,
    visible: bool,
    closed: bool,
    // The viewer has shown a frame of this generation, so pointer
    // coordinates and the guest agree on the output size.
    shown: bool,
    // The viewer sent a Resize while the guest held credit.
    crossing: bool,
    focused: bool,
    keys: [u64; 4],
    buttons: u8,
}

impl Session {
    pub fn new(side: Side) -> Self {
        Self {
            side,
            samples: 0,
            clock_pending: false,
            generation: 0,
            mode: None,
            requested: None,
            last: 0,
            outstanding: false,
            full: true,
            visible: true,
            closed: false,
            shown: false,
            crossing: false,
            focused: false,
            keys: [0; 4],
            buttons: 0,
        }
    }

    pub fn mode(&self) -> Option<Mode> {
        self.mode
    }

    /// A frame is waiting for its Ack or Refresh.
    pub fn outstanding(&self) -> bool {
        self.outstanding
    }

    /// The size the guest should confirm with Configured once its last
    /// frame is retired.
    pub fn pending(&self) -> Option<Mode> {
        self.mode.and(self.requested)
    }

    pub fn focused(&self) -> bool {
        self.focused
    }

    /// Keys and buttons that are down. The guest releases these whenever
    /// focus ends, including the implicit ends on Resize, hiding and Close.
    pub fn held(&self) -> Vec<u16> {
        let keys = KEYS.filter(|&c| self.keys[c as usize / 64] >> (c % 64) & 1 == 1);
        let buttons = BUTTONS.filter(|&c| self.buttons >> (c - BUTTONS.start()) & 1 == 1);
        keys.chain(buttons).collect()
    }

    /// Whether `send` would accept this message now. The viewer drops
    /// input that arrives while it may not be sent, such as a key-up for a
    /// key that was released when focus ended.
    pub fn allows(&self, msg: &Message) -> bool {
        self.generation_for(msg.kind(), self.side)
            .and_then(|g| self.clone().apply(msg, g))
            .is_ok()
    }

    /// Sequence and required base for the next capture, if credit is available.
    pub fn credit(&self) -> Option<(u64, u64)> {
        // The guest stops at a Resize it has read. The viewer must still
        // take the one frame that may already be on the way.
        let resizing = self.requested.is_some() && !(self.side == Side::Viewer && self.crossing);
        if self.closed || self.outstanding || !self.visible || resizing || self.mode.is_none() {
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
        wire::write(sink, msg, generation, self.timed())?;
        *self = next;
        Ok(())
    }

    pub fn receive(&mut self, source: &mut impl Read) -> Result<Message> {
        let peer = match self.side {
            Side::Viewer => Side::Guest,
            Side::Guest => Side::Viewer,
        };
        let (kind, len, generation) = wire::header(source, self.timed())?;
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
            Clock => {
                viewer
                    && !running
                    && self.requested.is_none()
                    && !self.clock_pending
                    && self.samples < 8
            }
            ClockReply => !viewer && self.clock_pending,
            Hello => viewer && !running && self.requested.is_none() && !self.clock_pending,
            Ready => !viewer && !running && self.requested.is_some(),
            Frame => !viewer && self.credit().is_some(),
            Ack => viewer && self.outstanding && self.visible,
            Refresh => viewer && self.outstanding,
            Resize => viewer && running && self.requested.is_none() && self.visible,
            Configured => !viewer && running && self.requested.is_some() && !self.outstanding,
            // Hide only while the guest has no credit, and show again only
            // after the hidden frame was retired.
            Visibility => viewer && running && self.visible == self.outstanding,
            Focus => viewer && running && self.visible && self.requested.is_none() && self.shown,
            Key | Pointer | Button | Wheel => viewer && self.focused,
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
            Message::Clock => self.clock_pending = true,
            Message::ClockReply(_) => {
                self.clock_pending = false;
                self.samples += 1;
            }
            Message::Hello(mode) | Message::Resize(mode) => {
                mode.validate()?;
                self.requested = Some(*mode);
                self.crossing = matches!(msg, Message::Resize(_)) && !self.outstanding;
                self.release();
            }
            Message::Ready(mode) | Message::Configured(mode) => {
                if self.requested != Some(*mode) {
                    return Err(Invalid("unexpected configuration"));
                }
                self.mode = self.requested.take();
                self.generation = generation;
                self.last = 0;
                self.full = true;
                self.shown = false;
            }
            Message::Frame(f) => {
                self.check_layout(f.sequence, f.base, &f.rects, f.pixels.len())?;
                if f.pixels.as_chunks::<4>().0.iter().any(|p| p[3] != 255) {
                    return Err(Invalid("non-opaque pixel"));
                }
                self.last = f.sequence;
                self.outstanding = true;
                self.crossing = false;
            }
            Message::Ack(seq) | Message::Refresh(seq) => {
                if *seq != self.last {
                    return Err(Invalid("wrong receipt"));
                }
                self.outstanding = false;
                self.full = matches!(msg, Message::Refresh(_));
                self.shown |= matches!(msg, Message::Ack(_));
            }
            Message::Visibility(visible) => {
                if *visible == self.visible {
                    return Err(Invalid("duplicate visibility"));
                }
                self.visible = *visible;
                self.full = true;
                self.release();
            }
            Message::Focus(focused) => {
                if *focused == self.focused {
                    return Err(Invalid("duplicate focus"));
                }
                self.release();
                self.focused = *focused;
            }
            Message::Key { code, pressed } => {
                if !KEYS.contains(code) {
                    return Err(Invalid("key code"));
                }
                let word = &mut self.keys[*code as usize / 64];
                toggle(word, 1 << (code % 64), *pressed)?;
            }
            Message::Button { code, pressed } => {
                if !BUTTONS.contains(code) {
                    return Err(Invalid("button code"));
                }
                let mut bits = u64::from(self.buttons);
                toggle(&mut bits, 1 << (code - BUTTONS.start()), *pressed)?;
                self.buttons = bits as u8;
            }
            Message::Pointer { x, y } => {
                let mode = self.mode.ok_or(Invalid("no mode"))?;
                if *x >= mode.width || *y >= mode.height {
                    return Err(Invalid("pointer position"));
                }
            }
            Message::Wheel { value, .. } => {
                if *value == 0 || value.unsigned_abs() > MAX_WHEEL as u32 {
                    return Err(Invalid("wheel value"));
                }
            }
            Message::Close => {
                self.closed = true;
                self.release();
            }
        }
        Ok(())
    }

    pub(super) fn timed(&self) -> bool {
        self.samples > 0
    }

    fn release(&mut self) {
        self.focused = false;
        self.keys = [0; 4];
        self.buttons = 0;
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
            // The subtraction checks above bound each endpoint by MAX_EDGE.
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

// A press must find the key up and a release must find it down. Windows
// auto-repeat and lost releases are the viewer's to filter.
fn toggle(word: &mut u64, bit: u64, pressed: bool) -> Result<()> {
    if (*word & bit != 0) == pressed {
        return Err(Invalid(if pressed { "already down" } else { "not down" }));
    }
    *word ^= bit;
    Ok(())
}
