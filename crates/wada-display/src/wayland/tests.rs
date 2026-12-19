use super::*;
use std::os::unix::net::UnixStream;

#[test]
fn damage_is_clipped_to_the_output() {
    let m = Mode {
        width: 320,
        height: 200,
        hz: 60,
    };
    let r = |x, y, width, height| Rect {
        x,
        y,
        width,
        height,
    };
    assert_eq!(clip(r(300, 190, 50, 50), m), Some(r(300, 190, 20, 10)));
    assert_eq!(clip(r(320, 0, 5, 5), m), None);
    assert_eq!(clip(r(0, 0, u32::MAX, u32::MAX), m), Some(m.screen()));
    assert_eq!(union(r(0, 0, 1, 1), r(5, 5, 1, 1)), r(0, 0, 6, 6));
}

// Read until `want` arrives, acknowledging frames on the way, as the
// Windows viewer does.
fn until(v: &mut Session, rx: &mut UnixStream, want: impl Fn(&Message) -> bool) -> Message {
    loop {
        let msg = v.receive(rx).unwrap();
        if want(&msg) {
            return msg;
        }
        if let Message::Frame(f) = &msg {
            v.send(rx, &Message::Ack(f.sequence)).unwrap();
        }
    }
}

fn full(msg: &Message, m: Mode) -> bool {
    matches!(msg, Message::Frame(f) if f.base == 0 && f.rects == [m.screen()])
}

/// Runs against a real compositor, e.g. headless sway, with
/// WADA_TEST_OUTPUT naming an output that Wada may resize.
#[test]
#[ignore = "needs a Wayland compositor with wlr protocols"]
fn compositor_round_trip() {
    let output = std::env::var("WADA_TEST_OUTPUT").unwrap();
    let mut desktop = Desktop::connect(&output, None, &keymap("us", "").unwrap()).unwrap();
    let (mut rx, tx) = UnixStream::pair().unwrap();
    let viewer = std::thread::spawn(move || {
        let mut v = Session::new(Side::Viewer);
        let m = Mode {
            width: 640,
            height: 400,
            hz: 60,
        };
        v.send(&mut rx, &Message::Hello(m)).unwrap();
        assert_eq!(v.receive(&mut rx).unwrap(), Message::Ready(m));
        let Message::Frame(f) = until(&mut v, &mut rx, |x| full(x, m)) else {
            unreachable!()
        };
        assert_eq!(f.pixels.len(), 640 * 400 * 4);
        v.send(&mut rx, &Message::Ack(f.sequence)).unwrap();
        for msg in [
            Message::Focus(true),
            Message::Pointer { x: 320, y: 200 },
            Message::Button {
                code: 0x110,
                pressed: true,
            },
            Message::Key {
                code: 42,
                pressed: true,
            },
            Message::Key {
                code: 30,
                pressed: true,
            },
            Message::Wheel {
                horizontal: false,
                value: 120,
            },
        ] {
            v.send(&mut rx, &msg).unwrap();
        }
        // Resizing releases the held button and keys on the guest.
        // Include an odd client size and restore before the compositor
        // gets any further damage. Each generation needs its own base.
        for (width, height, hz) in [
            (800, 600, 60),
            (1920, 1080, 60),
            (2560, 1440, 120),
            (2560, 1440, 144),
            (1365, 767, 60),
            (640, 400, 60),
            (1280, 720, 75),
            (1920, 1009, 75),
            (1280, 720, 75),
            (1920, 1009, 75),
        ] {
            let m = Mode { width, height, hz };
            v.send(&mut rx, &Message::Resize(m)).unwrap();
            until(&mut v, &mut rx, |x| *x == Message::Configured(m));
            let Message::Frame(f) = v.receive(&mut rx).unwrap() else {
                unreachable!()
            };
            assert_eq!((f.sequence, f.base), (1, 0));
            assert_eq!(f.rects, [m.screen()]);
            assert_eq!(f.pixels.len(), (width * height * 4) as usize);
            v.send(&mut rx, &Message::Ack(f.sequence)).unwrap();
        }
        v.send(&mut rx, &Message::Close).unwrap();
    });
    desktop.serve(tx).unwrap();
    viewer.join().unwrap();

    // Simulate the event cache missing the last transition. The output
    // really is maximized, and no further event is needed to prove it.
    desktop.queue.roundtrip(&mut desktop.state).unwrap();
    desktop.state.outputs[desktop.output].size = (1280, 720);
    desktop.state.outputs[desktop.output].refresh = 60000;
    desktop.state.applied = None;
    eprintln!("test: withholding the mode event");
    let m = Mode {
        width: 1920,
        height: 1009,
        hz: 75,
    };
    let base = desktop.first_frame(m).unwrap().unwrap();
    assert_eq!(base.rects, [m.screen()]);
    assert_eq!(base.pixels.len(), 1920 * 1009 * 4);
}

#[test]
fn stale_mode_events_only_delay_probing_the_real_frame() {
    let wanted = Mode {
        width: 1920,
        height: 1009,
        hz: 75,
    };
    let mut seen = Observed {
        size: (1280, 720),
        refresh: 75000,
        applied: None,
        offered: Some((1280, 720)),
    };
    assert!(!seen.probe(wanted, Duration::ZERO));
    assert!(seen.probe(wanted, Duration::from_millis(200)));
    seen.applied = Some(true);
    assert!(seen.probe(wanted, Duration::ZERO));
    seen.size = (1920, 1009);
    seen.applied = None;
    seen.refresh = 60000;
    assert!(!seen.probe(wanted, Duration::ZERO));
    assert!(seen.probe(wanted, Duration::from_millis(200)));
    let info = seen.report(wanted);
    for field in [
        "requested=1920x1009@75000 mHz",
        "wl_output=1920x1009@60000 mHz",
        "applied=None",
        "screencopy=Some((1280, 720))",
    ] {
        assert!(info.contains(field), "{info}");
    }
    for refresh in [0, 74999, 75000] {
        seen.refresh = refresh;
        assert!(seen.probe(wanted, Duration::ZERO));
    }
}
