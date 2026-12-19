//! The guest and viewer have unrelated monotonic epochs. A guest sample
//! taken between send and receive bounds the offset to that round trip.
use anyhow::{Result, ensure};
use std::{
    io::{Read, Write},
    sync::OnceLock,
    time::Instant,
};
use wada_core::display::{Message, Mode, Session};

pub fn now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

#[cfg(target_os = "linux")]
pub fn hello(session: &mut Session, stream: &mut (impl Read + Write)) -> Result<Message> {
    loop {
        let msg = session.receive(stream)?;
        if msg != Message::Clock {
            return Ok(msg);
        }
        session.send(stream, &Message::ClockReply(now()))?;
    }
}

pub struct Age {
    offset: i128,
    error: u64,
    samples: Vec<i128>,
}

impl Age {
    pub fn calibrate(session: &mut Session, stream: &mut (impl Read + Write)) -> Result<Self> {
        let mut best = Self {
            offset: 0,
            error: u64::MAX,
            samples: Vec::new(),
        };
        for _ in 0..8 {
            let start = now();
            session.send(stream, &Message::Clock)?;
            let Message::ClockReply(remote) = session.receive(stream)? else {
                anyhow::bail!("clock calibration ended early")
            };
            let end = now();
            best.sample(start, remote, end);
        }
        ensure!(best.error < u64::MAX, "no clock sample");
        Ok(best)
    }

    fn sample(&mut self, start: u64, remote: u64, end: u64) {
        let error = (end - start).div_ceil(2);
        if error < self.error {
            self.error = error;
            self.offset = (i128::from(start) + i128::from(end)) / 2 - i128::from(remote);
        }
    }

    pub fn reset(&mut self) {
        self.samples.clear()
    }

    pub fn record(&mut self, m: Mode, capture: u64) {
        // Timestamps are untrusted telemetry only. Signed wide arithmetic
        // preserves clock error and cannot underflow on guest input.
        let age = i128::from(now()) - self.offset - i128::from(capture);
        self.samples.push(age);
        if self.samples.len() == crate::PHASE as usize {
            self.samples.sort_unstable();
            let percentile =
                |p: usize| self.samples[(p * self.samples.len()).div_ceil(100) - 1] as f64 / 1e6;
            println!(
                "{}x{} frame age ({} frames) p50 {:.2} ms, p95 {:.2} ms, initial clock uncertainty ±{:.3} ms",
                m.width,
                m.height,
                self.samples.len(),
                percentile(50),
                percentile(95),
                self.error as f64 / 1e6
            );
            self.reset();
        }
    }
}

#[test]
fn smallest_round_trip_bounds_offset() {
    let mut age = Age {
        offset: 0,
        error: u64::MAX,
        samples: vec![],
    };
    age.sample(1, 300, 103);
    age.sample(10, 105, 21);
    age.sample(10, u64::MAX, 50);
    assert_eq!((age.offset, age.error), (-90, 6));
}
