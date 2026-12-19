use super::{
    Frame, Invalid, MAX_FRAME, MAX_RECTS, Message, Mode, Read, Rect, Result, Session, Write,
};

const VERSION: u16 = 1;

#[derive(Clone, Copy)]
#[repr(u16)]
pub(super) enum Kind {
    Hello = 1,
    Ready,
    Frame,
    Ack,
    Resize,
    Configured,
    Visibility,
    Refresh,
    Focus,
    Key,
    Pointer,
    Button,
    Wheel,
    Close,
    Clock,
    ClockReply,
}

impl Message {
    pub(super) fn kind(&self) -> Kind {
        match self {
            Self::Hello(_) => Kind::Hello,
            Self::Ready(_) => Kind::Ready,
            Self::Frame(_) => Kind::Frame,
            Self::Ack(_) => Kind::Ack,
            Self::Resize(_) => Kind::Resize,
            Self::Configured(_) => Kind::Configured,
            Self::Visibility(_) => Kind::Visibility,
            Self::Refresh(_) => Kind::Refresh,
            Self::Focus(_) => Kind::Focus,
            Self::Key { .. } => Kind::Key,
            Self::Pointer { .. } => Kind::Pointer,
            Self::Button { .. } => Kind::Button,
            Self::Wheel { .. } => Kind::Wheel,
            Self::Close => Kind::Close,
            Self::Clock => Kind::Clock,
            Self::ClockReply(_) => Kind::ClockReply,
        }
    }
}

fn take<const N: usize>(src: &mut impl Read) -> Result<[u8; N]> {
    let mut buf = [0; N];
    src.read_exact(&mut buf)?;
    Ok(buf)
}

pub(super) fn header(src: &mut impl Read, timed: bool) -> Result<(Kind, usize, u64)> {
    let mut h = &take::<16>(src)?[..];
    if u16::from_le_bytes(take(&mut h)?) != VERSION {
        return Err(Invalid("version"));
    }
    let kind = match u16::from_le_bytes(take(&mut h)?) {
        1 => Kind::Hello,
        2 => Kind::Ready,
        3 => Kind::Frame,
        4 => Kind::Ack,
        5 => Kind::Resize,
        6 => Kind::Configured,
        7 => Kind::Visibility,
        8 => Kind::Refresh,
        9 => Kind::Focus,
        10 => Kind::Key,
        11 => Kind::Pointer,
        12 => Kind::Button,
        13 => Kind::Wheel,
        14 => Kind::Close,
        15 => Kind::Clock,
        16 => Kind::ClockReply,
        _ => return Err(Invalid("type")),
    };
    let len = u32::from_le_bytes(take(&mut h)?) as usize;
    let valid = match kind {
        Kind::Frame if timed => (48..=MAX_FRAME + 8).contains(&len),
        Kind::Frame => (40..=MAX_FRAME).contains(&len),
        Kind::Hello | Kind::Ready | Kind::Resize | Kind::Configured => len == 12,
        Kind::Ack | Kind::Refresh => len == 8,
        Kind::Visibility | Kind::Focus => len == 1,
        Kind::Key | Kind::Button => len == 3,
        Kind::Pointer => len == 8,
        Kind::Wheel => len == 5,
        Kind::Close | Kind::Clock => len == 0,
        Kind::ClockReply => len == 8,
    };
    if !valid {
        return Err(Invalid("payload length"));
    }
    Ok((kind, len, u64::from_le_bytes(take(&mut h)?)))
}

pub(super) fn read(
    src: &mut impl Read,
    kind: Kind,
    len: usize,
    state: &Session,
) -> Result<Message> {
    let mode = |r: &mut _| -> Result<Mode> {
        Ok(Mode {
            width: u32::from_le_bytes(take(r)?),
            height: u32::from_le_bytes(take(r)?),
            hz: u32::from_le_bytes(take(r)?),
        })
    };
    let flag = |r: &mut _, what| -> Result<bool> {
        match take(r)? {
            [0] => Ok(false),
            [1] => Ok(true),
            _ => Err(Invalid(what)),
        }
    };
    let press = |r: &mut _| -> Result<(u16, bool)> {
        Ok((u16::from_le_bytes(take(r)?), flag(r, "pressed")?))
    };
    Ok(match kind {
        Kind::Hello => Message::Hello(mode(src)?),
        Kind::Ready => Message::Ready(mode(src)?),
        Kind::Resize => Message::Resize(mode(src)?),
        Kind::Configured => Message::Configured(mode(src)?),
        Kind::Visibility => Message::Visibility(flag(src, "visibility")?),
        Kind::Focus => Message::Focus(flag(src, "focus")?),
        Kind::Key => {
            let (code, pressed) = press(src)?;
            Message::Key { code, pressed }
        }
        Kind::Button => {
            let (code, pressed) = press(src)?;
            Message::Button { code, pressed }
        }
        Kind::Pointer => Message::Pointer {
            x: u32::from_le_bytes(take(src)?),
            y: u32::from_le_bytes(take(src)?),
        },
        Kind::Wheel => Message::Wheel {
            horizontal: flag(src, "wheel axis")?,
            value: i32::from_le_bytes(take(src)?),
        },
        Kind::Ack => Message::Ack(u64::from_le_bytes(take(src)?)),
        Kind::Refresh => Message::Refresh(u64::from_le_bytes(take(src)?)),
        Kind::Close => Message::Close,
        Kind::Clock => Message::Clock,
        Kind::ClockReply => Message::ClockReply(u64::from_le_bytes(take(src)?)),
        Kind::Frame => {
            let (captured_ns, len) = if state.timed() {
                (u64::from_le_bytes(take(src)?), len - 8)
            } else {
                (0, len)
            };
            let sequence = u64::from_le_bytes(take(src)?);
            let base = u64::from_le_bytes(take(src)?);
            let count = u32::from_le_bytes(take(src)?) as usize;
            if !(1..=MAX_RECTS).contains(&count) || len < 20 + count * 16 {
                return Err(Invalid("rectangle table"));
            }
            let mut rects = Vec::with_capacity(count);
            for _ in 0..count {
                rects.push(Rect {
                    x: u32::from_le_bytes(take(src)?),
                    y: u32::from_le_bytes(take(src)?),
                    width: u32::from_le_bytes(take(src)?),
                    height: u32::from_le_bytes(take(src)?),
                });
            }
            let bytes = len - 20 - count * 16;
            state.check_layout(sequence, base, &rects, bytes)?;
            let mut pixels = vec![0; bytes];
            src.read_exact(&mut pixels)?;
            Message::Frame(Frame {
                captured_ns,
                sequence,
                base,
                rects,
                pixels,
            })
        }
    })
}

pub(super) fn write(
    dst: &mut impl Write,
    msg: &Message,
    generation: u64,
    timed: bool,
) -> Result<()> {
    // The frame has already passed the geometry and length checks. Keep the
    // small fields together without copying multi-megabyte pixel payloads.
    let mut buf = Vec::with_capacity(64);
    buf.extend(VERSION.to_le_bytes());
    buf.extend((msg.kind() as u16).to_le_bytes());
    buf.extend([0; 4]);
    buf.extend(generation.to_le_bytes());
    let mut pixels = &[][..];
    match msg {
        Message::Hello(m) | Message::Ready(m) | Message::Resize(m) | Message::Configured(m) => {
            for v in [m.width, m.height, m.hz] {
                buf.extend(v.to_le_bytes());
            }
        }
        Message::Ack(n) | Message::Refresh(n) => buf.extend(n.to_le_bytes()),
        Message::Visibility(v) | Message::Focus(v) => buf.push(u8::from(*v)),
        Message::Key { code, pressed } | Message::Button { code, pressed } => {
            buf.extend(code.to_le_bytes());
            buf.push(u8::from(*pressed));
        }
        Message::Pointer { x, y } => {
            buf.extend(x.to_le_bytes());
            buf.extend(y.to_le_bytes());
        }
        Message::Wheel { horizontal, value } => {
            buf.push(u8::from(*horizontal));
            buf.extend(value.to_le_bytes());
        }
        Message::Close | Message::Clock => (),
        Message::ClockReply(t) => buf.extend(t.to_le_bytes()),
        Message::Frame(f) => {
            if timed {
                buf.extend(f.captured_ns.to_le_bytes());
            }
            buf.extend(f.sequence.to_le_bytes());
            buf.extend(f.base.to_le_bytes());
            buf.extend((f.rects.len() as u32).to_le_bytes());
            for r in &f.rects {
                for v in [r.x, r.y, r.width, r.height] {
                    buf.extend(v.to_le_bytes());
                }
            }
            pixels = &f.pixels;
        }
    }
    let len = (buf.len() - 16 + pixels.len()) as u32;
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    dst.write_all(&buf)?;
    dst.write_all(pixels)?;
    dst.flush()?;
    Ok(())
}
