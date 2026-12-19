use super::*;
const M: Mode = Mode {
    width: 320,
    height: 200,
    hz: 60,
};

fn encode(s: &mut Session, m: &Message) -> Vec<u8> {
    let mut bytes = vec![];
    s.send(&mut bytes, m).unwrap();
    bytes
}

fn exchange(from: &mut Session, to: &mut Session, msg: Message) {
    let bytes = encode(from, &msg);
    assert_eq!(to.receive(&mut bytes.as_slice()).unwrap(), msg);
}

fn pair() -> (Session, Session) {
    let mut v = Session::new(Side::Viewer);
    let mut g = Session::new(Side::Guest);
    exchange(&mut v, &mut g, Message::Hello(M));
    exchange(&mut g, &mut v, Message::Ready(M));
    (v, g)
}

fn full(n: u64) -> Message {
    Message::Frame(Frame {
        captured_ns: 0,
        sequence: n,
        base: 0,
        rects: vec![M.screen()],
        pixels: vec![255; 320 * 200 * 4],
    })
}

fn delta() -> Message {
    Message::Frame(Frame {
        captured_ns: 0,
        sequence: 2,
        base: 1,
        rects: vec![
            Rect {
                x: 0,
                y: 1,
                width: 1,
                height: 1,
            },
            Rect {
                x: 1,
                y: 1,
                width: 1,
                height: 1,
            },
        ],
        pixels: vec![255; 8],
    })
}

fn reject(state: &Session, bytes: &[u8]) {
    assert!(state.clone().receive(&mut &*bytes).is_err());
}

#[test]
fn header_layout_truncation_and_unknown_types() {
    let guest = Session::new(Side::Guest);
    let hello = encode(&mut Session::new(Side::Viewer), &Message::Hello(M));
    assert_eq!(
        &hello[..16],
        &[1, 0, 1, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    for i in 0..hello.len() {
        reject(&guest, &hello[..i]);
    }
    for (offset, value) in [
        (0, 2),
        (2, 0),
        (2, 9),
        (2, 13),
        (2, 17),
        (4, 11),
        (4, 13),
        (6, 1),
        (8, 1),
    ] {
        let mut bad = hello.clone();
        bad[offset] = value;
        reject(&guest, &bad);
    }
    reject(&Session::new(Side::Viewer), &hello);
    let (v, mut g) = pair();
    let mut bytes = encode(&mut g, &full(1));
    for i in [0, 15, 16, 20, 35, 36, 48, 52, bytes.len() - 1] {
        reject(&v, &bytes[..i]);
    }
    for len in [0, 39, MAX_FRAME as u32 + 1, u32::MAX] {
        bytes[4..8].copy_from_slice(&len.to_le_bytes());
        assert!(matches!(
            v.clone().receive(&mut &bytes[..16]),
            Err(Invalid("payload length"))
        ));
    }
}

#[test]
fn bad_modes_and_handshake() {
    for m in [
        Mode { width: 319, ..M },
        Mode { height: 199, ..M },
        Mode {
            width: MAX_EDGE + 1,
            ..M
        },
        Mode {
            height: MAX_EDGE + 1,
            ..M
        },
        Mode { hz: 0, ..M },
        Mode {
            hz: MAX_HZ + 1,
            ..M
        },
        Mode {
            width: 3840,
            height: 2161,
            ..M
        },
        Mode {
            width: u32::MAX,
            height: u32::MAX,
            ..M
        },
    ] {
        assert!(
            Session::new(Side::Viewer)
                .send(&mut vec![], &Message::Hello(m))
                .is_err()
        );
    }
    let (mut v, mut g) = pair();
    assert!(g.send(&mut vec![], &Message::Hello(M)).is_err());
    assert!(v.send(&mut vec![], &full(1)).is_err());
    assert!(v.send(&mut vec![], &Message::Hello(M)).is_err());
    assert!(g.send(&mut vec![], &Message::Ready(M)).is_err());
    assert!(v.send(&mut vec![], &Message::Ack(0)).is_err());
    exchange(&mut v, &mut g, Message::Close);
    assert!(g.send(&mut vec![], &full(1)).is_err());
}

#[test]
fn bounds_overflow_overlap_and_exact_layout() {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    let frame = encode(&mut g, &delta());
    for i in 0..frame.len() {
        reject(&v, &frame[..i]);
    }
    for (offset, n) in [
        (4, 59),
        (4, 61),
        (8, 0),
        (8, 2),
        (16, 1),
        (16, 3),
        (24, 2),
        (24, 0),
        (32, 0),
        (32, 65),
        (32, 3),
        (36, u32::MAX),
        (40, 200),
        (44, 0),
        (48, 0),
        (44, u32::MAX),
        (48, u32::MAX),
        (52, 0),
        (52, 320),
        (56, u32::MAX),
    ] {
        let mut bad = frame.clone();
        bad[offset..offset + 4].copy_from_slice(&n.to_le_bytes());
        assert!(
            matches!(v.clone().receive(&mut bad.as_slice()), Err(Invalid(_))),
            "{offset} {n}"
        );
    }
    let mut bad = frame.clone();
    *bad.last_mut().unwrap() = 0;
    reject(&v, &bad);
    assert_eq!(v.receive(&mut frame.as_slice()).unwrap(), delta());
    reject(&v, &frame);
}

#[test]
fn receipts_refresh_resize_and_generations() {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    assert!(g.send(&mut vec![], &full(2)).is_err());
    assert!(v.send(&mut vec![], &Message::Refresh(0)).is_err());
    assert!(v.send(&mut vec![], &Message::Ack(2)).is_err());
    let ack = encode(&mut v, &Message::Ack(1));
    g.receive(&mut ack.as_slice()).unwrap();
    reject(&g, &ack);
    exchange(&mut g, &mut v, delta());
    exchange(&mut v, &mut g, Message::Refresh(2));
    assert_eq!(g.credit(), Some((3, 0)));
    assert!(
        g.send(
            &mut vec![],
            &Message::Frame(Frame {
                captured_ns: 0,
                sequence: 3,
                base: 2,
                rects: vec![M.screen()],
                pixels: vec![]
            })
        )
        .is_err()
    );
    exchange(&mut g, &mut v, full(3));
    let mode = Mode {
        width: 3840,
        height: 2160,
        hz: MAX_HZ,
    };
    exchange(&mut v, &mut g, Message::Resize(mode));
    assert!(v.send(&mut vec![], &Message::Resize(M)).is_err());
    assert!(g.send(&mut vec![], &Message::Configured(mode)).is_err());
    exchange(&mut v, &mut g, Message::Ack(3));
    assert!(g.send(&mut vec![], &Message::Configured(M)).is_err());
    exchange(&mut g, &mut v, Message::Configured(mode));
    assert_eq!(g.credit(), Some((1, 0)));
    assert!(g.send(&mut vec![], &full(1)).is_err());
    let rects = (0..64)
        .map(|y| Rect {
            x: 0,
            y,
            width: 1,
            height: 1,
        })
        .collect();
    assert!(
        g.send(
            &mut vec![],
            &Message::Frame(Frame {
                captured_ns: 0,
                sequence: 1,
                base: 0,
                rects,
                pixels: vec![255; 256]
            })
        )
        .is_err()
    );
    exchange(
        &mut g,
        &mut v,
        Message::Frame(Frame {
            captured_ns: 0,
            sequence: 1,
            base: 0,
            rects: vec![mode.screen()],
            pixels: vec![255; MAX_PIXELS as usize * 4],
        }),
    );
    reject(&g, &ack);
}

#[test]
fn hidden_frames_and_counter_exhaustion() {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    let hidden = encode(&mut v, &Message::Visibility(false));
    let mut bad = hidden.clone();
    bad[16] = 2;
    reject(&g, &bad);
    g.receive(&mut hidden.as_slice()).unwrap();
    assert!(v.send(&mut vec![], &Message::Ack(1)).is_err());
    exchange(&mut v, &mut g, Message::Refresh(1));
    reject(&g, &hidden);
    assert_eq!(g.credit(), None);
    exchange(&mut v, &mut g, Message::Visibility(true));
    assert_eq!(g.credit(), Some((2, 0)));
    g.last = u64::MAX;
    assert_eq!(g.credit(), None);
    g.generation = u64::MAX;
    g.requested = Some(M);
    assert!(g.send(&mut vec![], &Message::Configured(M)).is_err());
}

#[test]
fn rejects_wrong_control_lengths_before_body_and_fragmented_reads_work() {
    for (kind, expected) in [
        (1, 12),
        (2, 12),
        (4, 8),
        (5, 12),
        (6, 12),
        (7, 1),
        (8, 8),
        (9, 1),
        (10, 3),
        (11, 8),
        (12, 3),
        (13, 5),
        (14, 0),
        (15, 0),
        (16, 8),
    ] {
        for length in [expected + 1, 257, u32::MAX] {
            let mut h = [0u8; 16];
            h[0] = 1;
            h[2] = kind;
            h[4..8].copy_from_slice(&length.to_le_bytes());
            assert!(matches!(
                wire::header(&mut &h[..], false),
                Err(Invalid("payload length"))
            ));
        }
    }
    struct Fragmented<'a>(&'a [u8]);
    impl Read for Fragmented<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(3);
            self.0.read(&mut buf[..n])
        }
    }
    let (mut v, mut g) = pair();
    let mut bytes = encode(&mut g, &full(1));
    assert_eq!(v.receive(&mut Fragmented(&bytes)).unwrap(), full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    // A late full frame cannot reset sequence history.
    reject(&v, &bytes);
    bytes[16..24].copy_from_slice(&2u64.to_le_bytes());
    assert_eq!(v.receive(&mut Fragmented(&bytes)).unwrap(), full(2));
}

#[test]
fn accepts_exactly_sixty_four_adjacent_rectangles_and_rejects_a_sixty_fifth() {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    let strips = |n: u32| {
        Message::Frame(Frame {
            captured_ns: 0,
            sequence: 2,
            base: 1,
            rects: (0..n)
                .map(|x| Rect {
                    x,
                    y: 0,
                    width: 1,
                    height: 200,
                })
                .collect(),
            pixels: vec![255; n as usize * 200 * 4],
        })
    };
    for n in [0, 65] {
        assert!(g.send(&mut vec![], &strips(n)).is_err());
    }
    exchange(&mut g, &mut v, strips(64));
}

#[test]
fn a_resize_sent_while_idle_can_cross_one_frame() {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    let mode = Mode { width: 640, ..M };
    // Both ends write before either reads.
    let resize = encode(&mut v, &Message::Resize(mode));
    let frame = encode(&mut g, &delta());
    assert_eq!(v.receive(&mut frame.as_slice()).unwrap(), delta());
    assert!(v.send(&mut vec![], &Message::Resize(M)).is_err());
    let ack = encode(&mut v, &Message::Ack(2));
    g.receive(&mut resize.as_slice()).unwrap();
    assert_eq!(g.credit(), None);
    assert!(g.send(&mut vec![], &Message::Configured(mode)).is_err());
    g.receive(&mut ack.as_slice()).unwrap();
    assert_eq!(g.credit(), None);
    exchange(&mut g, &mut v, Message::Configured(mode));
    assert_eq!(g.credit(), Some((1, 0)));
    // Only one frame can cross, and none once the viewer has a frame.
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    let mut early = g.clone();
    let second = encode(&mut early, &delta());
    exchange(&mut v, &mut g, Message::Resize(mode));
    v.receive(&mut second.as_slice()).unwrap();
    encode(&mut v, &Message::Ack(2));
    let mut third = second.clone();
    third[16..24].copy_from_slice(&3u64.to_le_bytes());
    third[24..32].copy_from_slice(&2u64.to_le_bytes());
    reject(&v, &third);
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Resize(mode));
    exchange(&mut v, &mut g, Message::Ack(1));
    reject(&v, &encode(&mut g.clone().tap_credit(), &full(2)));
}

impl Session {
    // Let a test write a frame the guest's own state would refuse.
    fn tap_credit(mut self) -> Self {
        self.requested = None;
        self
    }
}

#[test]
fn hiding_waits_for_a_frame_so_it_never_crosses_one() {
    let (mut v, mut g) = pair();
    assert!(v.send(&mut vec![], &Message::Visibility(false)).is_err());
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Visibility(false));
    assert!(v.send(&mut vec![], &Message::Visibility(true)).is_err());
    exchange(&mut v, &mut g, Message::Refresh(1));
    exchange(&mut v, &mut g, Message::Visibility(true));
    assert_eq!(g.credit(), Some((2, 0)));
}

fn shown() -> (Session, Session) {
    let (mut v, mut g) = pair();
    exchange(&mut g, &mut v, full(1));
    exchange(&mut v, &mut g, Message::Ack(1));
    (v, g)
}

fn both_reject(v: &Session, msg: &Message) {
    assert!(!v.allows(msg), "{msg:?}");
    assert!(v.clone().send(&mut vec![], msg).is_err(), "{msg:?}");
}

#[test]
fn input_needs_focus_on_a_shown_output() {
    let key = |code, pressed| Message::Key { code, pressed };
    let (mut v, mut g) = pair();
    both_reject(&v, &Message::Focus(true));
    exchange(&mut g, &mut v, full(1));
    both_reject(&v, &Message::Focus(true));
    exchange(&mut v, &mut g, Message::Ack(1));
    both_reject(&v, &key(30, true));
    both_reject(&v, &Message::Focus(false));
    exchange(&mut v, &mut g, Message::Focus(true));
    both_reject(&v, &Message::Focus(true));
    for msg in [
        key(30, true),
        key(125, true),
        Message::Pointer { x: 319, y: 199 },
        Message::Button {
            code: 0x110,
            pressed: true,
        },
        Message::Wheel {
            horizontal: false,
            value: -120,
        },
        Message::Wheel {
            horizontal: true,
            value: MAX_WHEEL,
        },
        key(30, false),
    ] {
        assert!(v.allows(&msg));
        exchange(&mut v, &mut g, msg);
    }
    assert_eq!(g.held(), [125, 0x110]);
    assert_eq!(v.held(), g.held());
    for msg in [
        key(125, true),
        key(30, false),
        key(0, true),
        key(0x100, true),
        Message::Button {
            code: 0x110,
            pressed: true,
        },
        Message::Button {
            code: 0x118,
            pressed: true,
        },
        Message::Button {
            code: 0x111,
            pressed: false,
        },
        Message::Pointer { x: 320, y: 0 },
        Message::Pointer { x: 0, y: 200 },
        Message::Wheel {
            horizontal: false,
            value: 0,
        },
        Message::Wheel {
            horizontal: false,
            value: -MAX_WHEEL - 1,
        },
        Message::Wheel {
            horizontal: false,
            value: i32::MIN,
        },
    ] {
        both_reject(&v, &msg);
    }
    exchange(&mut v, &mut g, Message::Focus(false));
    assert!(g.held().is_empty() && !g.focused());
    both_reject(&v, &key(125, false));
}

#[test]
fn resize_hide_and_close_release_everything() {
    let press = Message::Key {
        code: 42,
        pressed: true,
    };
    let mode = Mode { width: 640, ..M };
    let (mut v, mut g) = shown();
    exchange(&mut v, &mut g, Message::Focus(true));
    exchange(&mut v, &mut g, press.clone());
    exchange(&mut v, &mut g, Message::Resize(mode));
    assert!(g.held().is_empty() && !g.focused() && !v.focused());
    both_reject(&v, &Message::Focus(true));
    exchange(&mut g, &mut v, Message::Configured(mode));
    // The old picture is still up until the first frame of this size.
    both_reject(&v, &Message::Focus(true));
    exchange(
        &mut g,
        &mut v,
        Message::Frame(Frame {
            captured_ns: 0,
            sequence: 1,
            base: 0,
            rects: vec![mode.screen()],
            pixels: vec![255; 640 * 200 * 4],
        }),
    );
    exchange(&mut v, &mut g, Message::Ack(1));
    exchange(&mut v, &mut g, Message::Focus(true));
    exchange(&mut v, &mut g, Message::Pointer { x: 639, y: 0 });
    exchange(&mut v, &mut g, press.clone());
    exchange(
        &mut g,
        &mut v,
        Message::Frame(Frame {
            captured_ns: 0,
            sequence: 2,
            base: 1,
            rects: vec![Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            }],
            pixels: vec![255; 4],
        }),
    );
    exchange(&mut v, &mut g, Message::Visibility(false));
    assert!(g.held().is_empty() && !g.focused());
    both_reject(&v, &Message::Focus(true));
    exchange(&mut v, &mut g, Message::Refresh(2));
    exchange(&mut v, &mut g, Message::Visibility(true));
    exchange(&mut v, &mut g, Message::Focus(true));
    exchange(&mut v, &mut g, press);
    exchange(&mut g, &mut v, Message::Close);
    assert!(v.held().is_empty() && !v.focused());
}

#[test]
fn input_wire_format_and_bad_flags() {
    let (mut v, g) = shown();
    let focus = encode(&mut v, &Message::Focus(true));
    assert_eq!(&focus[2..8], &[9, 0, 1, 0, 0, 0]);
    assert_eq!(focus[16], 1);
    let mut bad = focus.clone();
    bad[16] = 2;
    reject(&g, &bad);
    let mut g = g;
    g.receive(&mut focus.as_slice()).unwrap();
    let key = encode(
        &mut v,
        &Message::Key {
            code: 0x1c,
            pressed: true,
        },
    );
    assert_eq!(&key[16..], &[0x1c, 0, 1]);
    let mut bad = key.clone();
    bad[18] = 7;
    reject(&g, &bad);
    let wheel = encode(
        &mut v,
        &Message::Wheel {
            horizontal: true,
            value: -240,
        },
    );
    assert_eq!(&wheel[16..], &[1, 0x10, 0xff, 0xff, 0xff]);
    let pointer = encode(&mut v, &Message::Pointer { x: 2, y: 3 });
    assert_eq!(&pointer[16..], &[2, 0, 0, 0, 3, 0, 0, 0]);
    for bytes in [key, wheel, pointer] {
        g.receive(&mut bytes.as_slice()).unwrap();
    }
    // The guest never sends input.
    let (mut v2, mut g2) = shown();
    exchange(&mut v2, &mut g2, Message::Focus(true));
    assert!(
        g2.send(&mut vec![], &Message::Pointer { x: 0, y: 0 })
            .is_err()
    );
}

#[test]
fn calibration_is_bounded_and_optional() {
    let mut v = Session::new(Side::Viewer);
    let mut g = Session::new(Side::Guest);
    assert!(!g.allows(&Message::ClockReply(0)));
    for n in 0..8 {
        exchange(&mut v, &mut g, Message::Clock);
        assert!(!v.allows(&Message::Clock));
        assert!(!v.allows(&Message::Hello(M)));
        exchange(&mut g, &mut v, Message::ClockReply(n));
    }
    assert!(!v.allows(&Message::Clock));
    exchange(&mut v, &mut g, Message::Hello(M));
    exchange(&mut g, &mut v, Message::Ready(M));
    assert!(!g.allows(&Message::ClockReply(1)));
    let Message::Frame(mut f) = full(1) else {
        unreachable!()
    };
    f.captured_ns = u64::MAX;
    reject(&v, &encode(&mut pair().1, &full(1)));
    exchange(&mut g, &mut v, Message::Frame(f));
}
