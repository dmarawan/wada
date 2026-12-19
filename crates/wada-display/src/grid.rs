//! Deterministic scene. The clock keeps moving while transport credit is
//! exhausted. Reconstruct the swept bounds when credit returns.
use anyhow::{Result, bail};
use std::io::{Read, Write};
use std::time::Instant;
use wada_core::display::{Frame, Message, Mode, Rect, Session, Side};

use crate::PHASE;
const EDGE: u32 = 48;

fn square(m: Mode, tick: u64) -> Rect {
    let bounce = |limit: u32, speed: u64| {
        let span = limit - EDGE;
        let phase = (tick % (2 * span) as u64 * speed % (2 * span) as u64) as u32;
        phase.min(2 * span - phase)
    };
    Rect {
        x: bounce(m.width, 7),
        y: bounce(m.height, 5),
        width: EDGE,
        height: EDGE,
    }
}

fn damage(m: Mode, old: u64, tick: u64) -> Rect {
    if tick.saturating_sub(old) > 64 {
        return m.screen();
    }
    let mut area = square(m, old);
    for t in old..tick {
        let s = square(m, t + 1);
        let x = area.x.min(s.x);
        let y = area.y.min(s.y);
        area = Rect {
            x,
            y,
            width: (area.x + area.width).max(s.x + EDGE) - x,
            height: (area.y + area.height).max(s.y + EDGE) - y,
        };
    }
    area
}

fn background(m: Mode) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((m.width * m.height * 4) as usize);
    for y in 0..m.height {
        for x in 0..m.width {
            bytes.extend([
                (x / 64 * 37) as u8,
                (y / 64 * 71) as u8,
                ((x / 64 + y / 64) * 23) as u8,
                255,
            ]);
        }
    }
    bytes
}

fn capture(grid: &[u8], m: Mode, area: Rect, tick: u64) -> Vec<u8> {
    let s = square(m, tick);
    let mut pixels = Vec::with_capacity((area.width * area.height * 4) as usize);
    for y in area.y..area.y + area.height {
        let start = ((y * m.width + area.x) * 4) as usize;
        pixels.extend_from_slice(&grid[start..start + (area.width * 4) as usize]);
    }
    for y in s.y..s.y + EDGE {
        let start = (((y - area.y) * area.width + s.x - area.x) * 4) as usize;
        pixels[start..start + (4 * EDGE) as usize].fill(255);
    }
    pixels
}

/// Input the guest has read, with the keys and buttons it released. A
/// focus change, Resize, hiding or Close releases everything that was down.
pub struct Input<'a> {
    pub message: &'a Message,
    pub released: &'a [u16],
}

/// `tick` paces the scene and returns `None` while nothing changed. The
/// guest keeps reading controls and input while it is idle.
pub fn serve(
    mut stream: impl Read + Write + std::os::fd::AsFd,
    mut tick: impl FnMut(Mode) -> Option<u64>,
    mut input: impl FnMut(Input),
) -> Result<()> {
    let mut session = Session::new(Side::Guest);
    let Message::Hello(mut mode) = crate::timing::hello(&mut session, &mut stream)? else {
        return Ok(());
    };
    session.send(&mut stream, &Message::Ready(mode))?;
    let mut grid = background(mode);
    let mut last_tick = 0;
    let mut start = Instant::now();
    let mut bytes = 0;
    loop {
        if let Some(m) = session.pending().filter(|_| !session.outstanding()) {
            session.send(&mut stream, &Message::Configured(m))?;
            mode = m;
            grid = background(m);
            start = Instant::now();
            bytes = 0;
        }
        let ready = match session.credit() {
            // A new size, a Refresh or showing again needs a full image
            // even if the scene has not moved.
            Some((sequence, base)) => match tick(mode) {
                Some(now) => Some((sequence, base, now)),
                None if base == 0 => Some((sequence, base, last_tick)),
                None => None,
            },
            None => None,
        };
        if let Some((sequence, base, now)) = ready {
            let full = base == 0 || sequence <= PHASE;
            let area = if full {
                mode.screen()
            } else {
                damage(mode, last_tick, now)
            };
            last_tick = now;
            let captured_ns = crate::timing::now();
            let pixels = capture(&grid, mode, area, now);
            if sequence <= 2 * PHASE {
                bytes += pixels.len();
            }
            session.send(
                &mut stream,
                &Message::Frame(Frame {
                    captured_ns,
                    sequence,
                    base: if full { 0 } else { base },
                    rects: vec![area],
                    pixels,
                }),
            )?;
            crate::report(mode, sequence, &mut bytes, &mut start);
            continue;
        }
        // Idle with credit: only read what is already there. Hidden: wait
        // for the viewer as long as it takes. Otherwise a receipt is due.
        if session.credit().is_some() {
            if !crate::linux::readable(&stream, 0)? {
                continue;
            }
        } else if !session.outstanding() && session.pending().is_none() {
            crate::linux::readable(&stream, -1)?;
        }
        let held = session.held();
        let message = session.receive(&mut stream)?;
        let released: Vec<u16> = held
            .into_iter()
            .filter(|c| !session.held().contains(c))
            .collect();
        match message {
            Message::Close => return Ok(()),
            Message::Focus(_)
            | Message::Key { .. }
            | Message::Pointer { .. }
            | Message::Button { .. }
            | Message::Wheel { .. } => input(Input {
                message: &message,
                released: &released,
            }),
            Message::Visibility(_) | Message::Resize(_) | Message::Ack(_) | Message::Refresh(_) => {
                if !released.is_empty() {
                    input(Input {
                        message: &message,
                        released: &released,
                    })
                }
            }
            _ => bail!("unexpected display control"),
        }
    }
}

#[cfg(test)]
mod tests;
