use std::time::{Duration, Instant};
use wada_core::display::{MAX_EDGE, MAX_HZ, MAX_PIXELS, Mode};

// A maximized window may exceed just one limit. Scale both dimensions
// together so a wide desktop stays wide and fills the available area.
pub fn fit((w, h): (u32, u32), hz: u32) -> Mode {
    let scale = (MAX_EDGE as f64 / w.max(h) as f64)
        .min((MAX_PIXELS as f64 / (w as f64 * h as f64)).sqrt())
        .min(1.);
    let width = ((w as f64 * scale).floor() as u32).clamp(320, MAX_EDGE);
    Mode {
        width,
        height: ((h as f64 * scale).floor() as u32).clamp(200, MAX_EDGE.min(MAX_PIXELS / width)),
        hz: if hz <= 1 { 60 } else { hz.min(MAX_HZ) },
    }
}

pub struct Resize {
    target: Mode,
    since: Instant,
}

impl Resize {
    pub fn new(target: Mode, since: Instant) -> Self {
        Self { target, since }
    }

    // Track the latest intent even while Hello or another Resize is in
    // flight. Only Configured changes the actual output mode.
    pub fn settled(&mut self, desired: Mode, now: Instant) -> bool {
        if desired != self.target {
            *self = Self::new(desired, now);
        }
        now.duration_since(self.since) >= Duration::from_millis(150)
    }
}

#[test]
fn maximize_and_restore_while_waiting_for_configuration() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let original = fit((1280, 720), 60);
    let max = fit((2560, 1280), 60);
    assert_eq!((max.width, max.height), (2560, 1280));
    assert_eq!(fit((1080, 1440), 60).width, 1080);
    assert_eq!(fit((1365, 767), 60).width, 1365);
    let mut resize = Resize::new(original, start);
    assert!(!resize.settled(max, at(30)));
    assert!(resize.settled(max, at(180)));
    assert!(!resize.settled(fit((1400, 800), 60), at(200)));
    assert!(!resize.settled(original, at(210)));
    assert!(!resize.settled(original, at(350)));
    assert!(resize.settled(original, at(360)));
    assert!(resize.settled(original, at(490)));
}

#[test]
fn follow_refresh_without_breaking_the_frame_budget() {
    let m = fit((3440, 1440), 144);
    assert_eq!((m.width, m.height, m.hz), (3440, 1440, 144));
    assert_eq!(fit((2160, 3840), 120).height, 3840);
    assert_eq!(
        fit((7680, 4320), 360),
        Mode {
            width: 3840,
            height: 2160,
            hz: MAX_HZ
        }
    );
    assert_eq!(fit((1280, 720), 1).hz, 60);
    for w in [1, 320, 4096, 8192, u32::MAX] {
        for h in [1, 200, 2160, 8193, u32::MAX] {
            let m = fit((w, h), 165);
            assert!((320..=MAX_EDGE).contains(&m.width));
            assert!((200..=MAX_EDGE).contains(&m.height));
            assert!(m.width * m.height <= MAX_PIXELS);
        }
    }
}
