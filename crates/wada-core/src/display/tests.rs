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
        sequence: n,
        base: 0,
        rects: vec![M.screen()],
        pixels: vec![255; 320 * 200 * 4],
    })
}

fn delta() -> Message {
    Message::Frame(Frame {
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
        (2, 15),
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
        Mode { width: 1921, ..M },
        Mode { height: 1081, ..M },
        Mode { hz: 0, ..M },
        Mode { hz: 61, ..M },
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
        width: 1920,
        height: 1080,
        ..M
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
            sequence: 1,
            base: 0,
            rects: vec![mode.screen()],
            pixels: vec![255; 1920 * 1080 * 4],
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
