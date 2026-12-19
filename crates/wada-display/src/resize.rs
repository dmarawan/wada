use std::time::{Duration, Instant};
use wada_core::display::Mode;

// A maximized window may exceed just one limit. Scale both dimensions
// together so a wide desktop stays wide and fills the available area.
pub fn fit((w, h): (u32, u32), hz: u32) -> Mode {
    let scale = (1920.0 / w as f64).min(1080.0 / h as f64).min(1.);
    Mode {
        width: ((w as f64 * scale).round() as u32).clamp(320, 1920),
        height: ((h as f64 * scale).round() as u32).clamp(200, 1080),
        hz,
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
    assert_eq!((max.width, max.height), (1920, 960));
    assert_eq!(fit((1080, 1440), 60).width, 810);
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
