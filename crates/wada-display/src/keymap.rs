//! Windows input in guest terms. The guest's own layout and repeat logic
//! interpret the keys, so only physical positions cross the boundary.
use wada_core::display::Mode;

/// Linux evdev code for a Windows scan code (set 1, with the extended bit
/// from WM_KEYDOWN). Most plain codes are equal in both.
pub fn evdev(scan: u8, extended: bool) -> Option<u16> {
    let code = if extended {
        match scan {
            0x1c => 96,  // KP Enter
            0x1d => 97,  // Right Ctrl
            0x35 => 98,  // KP /
            0x37 => 99,  // Print Screen
            0x38 => 100, // Right Alt
            // Windows sends NumLock as an extended 0x45, Ctrl+Pause as 0x46.
            0x45 => 69,
            0x46 => 119,
            0x47 => 102, // Home
            0x48 => 103, // Up
            0x49 => 104, // Page Up
            0x4b => 105, // Left
            0x4d => 106, // Right
            0x4f => 107, // End
            0x50 => 108, // Down
            0x51 => 109, // Page Down
            0x52 => 110, // Insert
            0x53 => 111, // Delete
            0x5b => 125, // Left Windows
            0x5c => 126, // Right Windows
            0x5d => 127, // Menu
            0x10 => 165, // Previous track
            0x19 => 163, // Next track
            0x20 => 113, // Mute
            0x22 => 164, // Play/Pause
            0x24 => 166, // Stop
            0x2e => 114, // Volume down
            0x30 => 115, // Volume up
            _ => return None,
        }
    } else {
        match scan {
            0x45 => 119, // Pause arrives as a plain 0x45.
            0x01..=0x53 => u16::from(scan),
            0x54 => 99,                                  // Alt+Print Screen
            0x56 => 86,                                  // The key left of Z on ISO keyboards
            0x57 => 87,                                  // F11
            0x58 => 88,                                  // F12
            0x64..=0x6e => u16::from(scan) - 0x64 + 183, // F13–F23
            0x70 => 93,                                  // Katakana/Hiragana
            0x73 => 89,                                  // Ro
            0x76 => 194,                                 // F24
            0x79 => 92,                                  // Henkan
            0x7b => 94,                                  // Muhenkan
            0x7d => 124,                                 // Yen
            _ => return None,
        }
    };
    Some(code)
}

/// The guest pixel under a client-area point, or `None` in the bars. The
/// viewer centres the output and scales it evenly, as `present` draws it.
pub fn pointer(mode: Mode, width: u32, height: u32, x: i32, y: i32) -> Option<(u32, u32)> {
    if width == 0 || height == 0 || x < 0 || y < 0 {
        return None;
    }
    let (w, h, mw, mh) = (
        u64::from(width),
        u64::from(height),
        u64::from(mode.width),
        u64::from(mode.height),
    );
    // Integer arithmetic so the same point always lands on the same pixel.
    let (cw, ch) = if w * mh <= h * mw {
        (w, w * mh / mw)
    } else {
        (h * mw / mh, h)
    };
    let (ox, oy) = ((w - cw) / 2, (h - ch) / 2);
    let (x, y) = (x as u64, y as u64);
    if x < ox || y < oy || x >= ox + cw || y >= oy + ch || cw == 0 || ch == 0 {
        return None;
    }
    let gx = ((x - ox) * mw / cw).min(mw - 1);
    let gy = ((y - oy) * mh / ch).min(mh - 1);
    Some((gx as u32, gy as u32))
}

/// Only keys that Windows would otherwise take. Suppressing Super
/// itself lets the other half of the chord use ordinary window messages.
/// Remember which releases we owe even if Alt or Ctrl comes up first.
pub fn shortcut(held: &mut u8, vk: u32, pressed: bool, alt: bool, ctrl: bool) -> Option<u16> {
    let (mask, code, capture) = match vk {
        0x5b => (1, 125, true),      // left Super
        0x5c => (2, 126, true),      // right Super
        0x09 => (4, 15, alt),        // Tab
        0x1b => (8, 1, alt || ctrl), // Escape
        _ => return None,
    };
    if *held & mask == 0 && !(pressed && capture) {
        return None;
    }
    if pressed {
        *held |= mask;
    } else {
        *held &= !mask;
    }
    Some(code)
}

#[test]
fn only_desktop_shortcuts_bypass_window_messages() {
    let mut held = 0;
    for (vk, code, alt, ctrl) in [
        (0x5b, 125, false, false),
        (0x5c, 126, false, false),
        (9, 15, true, false),
        (27, 1, true, false),
        (27, 1, false, true),
    ] {
        assert_eq!(shortcut(&mut held, vk, true, alt, ctrl), Some(code));
        assert_eq!(shortcut(&mut held, vk, false, false, false), Some(code));
        assert_eq!(shortcut(&mut held, vk, false, false, false), None);
    }
    for vk in [9, 27, 65, 0x7b] {
        assert_eq!(shortcut(&mut held, vk, true, false, false), None);
    }
    for vk in [0x2e, 0x73] {
        assert_eq!(shortcut(&mut held, vk, true, true, true), None);
    }
    assert_eq!(held, 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_by_position() {
        assert_eq!(evdev(0x1e, false), Some(30)); // A
        assert_eq!(evdev(0x1c, false), Some(28)); // Enter
        assert_eq!(evdev(0x1c, true), Some(96));
        assert_eq!(evdev(0x1d, true), Some(97));
        assert_eq!(evdev(0x48, true), Some(103));
        assert_eq!(evdev(0x48, false), Some(72)); // KP 8
        assert_eq!(evdev(0x45, true), Some(69));
        assert_eq!(evdev(0x45, false), Some(119));
        assert_eq!(evdev(0x5b, true), Some(125));
        assert_eq!(evdev(0x58, false), Some(88));
        assert_eq!(evdev(0x6e, false), Some(193));
        assert_eq!(evdev(0x00, false), None);
        assert_eq!(evdev(0x2a, true), None); // fake shift from Print Screen
        for scan in 0..=255 {
            for ext in [false, true] {
                if let Some(code) = evdev(scan, ext) {
                    assert!(wada_core::display::KEYS.contains(&code));
                }
            }
        }
    }

    #[test]
    fn pointer_follows_the_letterbox() {
        let m = Mode {
            width: 1280,
            height: 720,
            hz: 60,
        };
        // 1600×1000 shows 1600×900 with 50-pixel bars, as in the design.
        assert_eq!(pointer(m, 1600, 1000, 800, 500), Some((640, 360)));
        assert_eq!(pointer(m, 1600, 1000, 0, 50), Some((0, 0)));
        assert_eq!(pointer(m, 1600, 1000, 1599, 949), Some((1279, 719)));
        assert_eq!(pointer(m, 1600, 1000, 800, 49), None);
        assert_eq!(pointer(m, 1600, 1000, 800, 950), None);
        assert_eq!(pointer(m, 1600, 1000, 1600, 500), None);
        assert_eq!(pointer(m, 1600, 1000, -1, 500), None);
        // Pillarbox, and an exact fit.
        assert_eq!(pointer(m, 2000, 720, 359, 0), None);
        assert_eq!(pointer(m, 2000, 720, 360, 0), Some((0, 0)));
        assert_eq!(pointer(m, 1280, 720, 1279, 719), Some((1279, 719)));
        assert_eq!(pointer(m, 0, 720, 0, 0), None);
    }
}
