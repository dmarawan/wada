//! Deterministic scene. The clock keeps moving while transport credit is
//! exhausted. Reconstruct the swept bounds when credit returns.
use anyhow::{Result, bail};
use std::io::{Read, Write};
use std::time::Instant;
use wada_core::display::{Frame, Message, Mode, Rect, Session, Side};

pub const PHASE: u64 = 120;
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

pub fn serve(
    mut stream: impl Read + Write + std::os::fd::AsFd,
    mut tick: impl FnMut(Mode) -> u64,
) -> Result<()> {
    let mut session = Session::new(Side::Guest);
    let Message::Hello(mut mode) = session.receive(&mut stream)? else {
        return Ok(());
    };
    session.send(&mut stream, &Message::Ready(mode))?;
    let mut grid = background(mode);
    let mut last_tick = 0;
    let mut start = Instant::now();
    let mut bytes = 0;
    let mut pending = None;
    loop {
        let (sequence, base) = session
            .credit()
            .ok_or_else(|| anyhow::anyhow!("missing frame credit"))?;
        let now = tick(mode);
        let full = base == 0 || sequence <= PHASE;
        let area = if full {
            mode.screen()
        } else {
            damage(mode, last_tick, now)
        };
        last_tick = now;
        let pixels = capture(&grid, mode, area, now);
        if sequence <= 2 * PHASE {
            bytes += pixels.len();
        }
        session.send(
            &mut stream,
            &Message::Frame(Frame {
                sequence,
                base: if full { 0 } else { base },
                rects: vec![area],
                pixels,
            }),
        )?;
        let mut visible = true;
        let mut retired = false;
        while !retired || !visible {
            if retired && !visible {
                crate::linux::wait_for_resume(&stream)?;
            }
            match session.receive(&mut stream)? {
                Message::Close => return Ok(()),
                Message::Visibility(v) => visible = v,
                Message::Resize(m) => pending = Some(m),
                Message::Ack(_) | Message::Refresh(_) => retired = true,
                _ => bail!("unexpected display control"),
            }
        }
        if sequence == PHASE || sequence == 2 * PHASE {
            let secs = start.elapsed().as_secs_f64();
            let kind = if sequence == PHASE { "full" } else { "damage" };
            println!(
                "{}x{} {kind}: {PHASE} frames, {bytes} pixel bytes in {secs:.3}s, {:.2} MB/s, {:.1} fps",
                mode.width,
                mode.height,
                bytes as f64 / secs / 1e6,
                PHASE as f64 / secs
            );
            start = Instant::now();
            bytes = 0;
        }
        if let Some(m) = pending.take() {
            session.send(&mut stream, &Message::Configured(m))?;
            mode = m;
            grid = background(m);
            start = Instant::now();
            bytes = 0;
        }
    }
}

#[cfg(test)]
mod tests;
