use super::*;
use std::os::unix::net::UnixStream;

#[test]
fn damage_includes_the_turn_between_samples() {
    let m = Mode {
        width: 320,
        height: 200,
        hz: 60,
    };
    let r = damage(m, 36, 42);
    assert_eq!(r.x + r.width, 319);
    assert!(r.width > EDGE);
    assert_eq!(damage(m, 1, 1000), m.screen());
}

// Independent full raster. This doesn't use the capture, damage, grid
// cache or square positioning functions.
fn reference(m: Mode, t: u64) -> Vec<u8> {
    let mut image = Vec::new();
    let bounce = |n: i64, span: i64| span - ((n % (2 * span)) - span).abs();
    let x = bounce(7 * t as i64, m.width as i64 - 48) as u32;
    let y = bounce(5 * t as i64, m.height as i64 - 48) as u32;
    for j in 0..m.height {
        for i in 0..m.width {
            let pixel = if (x..x + 48).contains(&i) && (y..y + 48).contains(&j) {
                [255; 4]
            } else {
                let col = (i >> 6) as u8;
                let row = (j >> 6) as u8;
                [
                    col.wrapping_mul(37),
                    row.wrapping_mul(71),
                    (col + row).wrapping_mul(23),
                    255,
                ]
            };
            image.extend(pixel);
        }
    }
    image
}

#[test]
fn every_frame_matches_full_render_across_stalls_refresh_and_resize() {
    compare(320, 200);
}

#[test]
#[ignore = "full-size raster comparison, run in release mode"]
fn full_size_reference() {
    compare(1280, 720);
    compare(1920, 1080);
}

fn compare(width: u32, height: u32) {
    let (mut rx, tx) = UnixStream::pair().unwrap();
    let worker = std::thread::spawn(move || {
        let mut tick = 0;
        serve(
            tx,
            |_| {
                tick += 3;
                Some(tick)
            },
            |_| panic!("no input expected"),
        )
    });
    let mut v = Session::new(Side::Viewer);
    let mut m = Mode {
        width,
        height,
        hz: 60,
    };
    v.send(&mut rx, &Message::Hello(m)).unwrap();
    assert_eq!(v.receive(&mut rx).unwrap(), Message::Ready(m));
    let mut image = vec![0; (width * height * 4) as usize];
    for i in 1..=PHASE + 8 {
        let Message::Frame(f) = v.receive(&mut rx).unwrap() else {
            panic!()
        };
        if i == PHASE + 1 {
            assert_ne!(f.base, 0);
            assert!(f.pixels.len() < image.len());
        }
        if i == PHASE + 3 || i == PHASE + 5 || i == PHASE + 6 {
            assert_eq!(f.base, 0);
        }
        let mut data = f.pixels.as_slice();
        for r in &f.rects {
            for y in r.y..r.y + r.height {
                let at = ((y * m.width + r.x) * 4) as usize;
                let n = r.width as usize * 4;
                image[at..at + n].copy_from_slice(&data[..n]);
                data = &data[n..];
            }
        }
        assert!(data.is_empty());
        assert!(image == reference(m, i * 3), "frame {i}");
        if i == PHASE + 8 {
            v.send(&mut rx, &Message::Close).unwrap();
            break;
        }
        if i == PHASE + 2 {
            v.send(&mut rx, &Message::Refresh(f.sequence)).unwrap();
            continue;
        }
        if i == PHASE + 4 {
            v.send(&mut rx, &Message::Visibility(false)).unwrap();
            v.send(&mut rx, &Message::Refresh(f.sequence)).unwrap();
            v.send(&mut rx, &Message::Visibility(true)).unwrap();
            continue;
        }
        if i == PHASE + 5 {
            m = Mode {
                width: 640,
                height: 400,
                hz: 60,
            };
            v.send(&mut rx, &Message::Resize(m)).unwrap();
        }
        v.send(&mut rx, &Message::Ack(f.sequence)).unwrap();
        if i == PHASE + 5 {
            assert_eq!(v.receive(&mut rx).unwrap(), Message::Configured(m));
            image.resize(640 * 400 * 4, 0);
        }
    }
    worker.join().unwrap().unwrap();
}

#[test]
fn an_idle_guest_answers_resize_and_input() {
    let (mut rx, tx) = UnixStream::pair().unwrap();
    let (log, seen) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut first = true;
        serve(
            tx,
            |_| {
                std::thread::sleep(std::time::Duration::from_millis(1));
                std::mem::take(&mut first).then_some(1)
            },
            |i| log.send((i.message.clone(), i.released.to_vec())).unwrap(),
        )
    });
    let mut m = Mode {
        width: 320,
        height: 200,
        hz: 60,
    };
    let mut v = Session::new(Side::Viewer);
    v.send(&mut rx, &Message::Hello(m)).unwrap();
    assert_eq!(v.receive(&mut rx).unwrap(), Message::Ready(m));
    let Message::Frame(f) = v.receive(&mut rx).unwrap() else {
        panic!()
    };
    v.send(&mut rx, &Message::Ack(f.sequence)).unwrap();
    let key = Message::Key {
        code: 30,
        pressed: true,
    };
    for msg in [Message::Focus(true), key.clone()] {
        v.send(&mut rx, &msg).unwrap();
        assert_eq!(seen.recv().unwrap(), (msg, vec![]));
    }
    m.width = 640;
    v.send(&mut rx, &Message::Resize(m)).unwrap();
    assert_eq!(seen.recv().unwrap(), (Message::Resize(m), vec![30]));
    assert_eq!(v.receive(&mut rx).unwrap(), Message::Configured(m));
    // The scene is still idle, but the new size needs a full image.
    let Message::Frame(f) = v.receive(&mut rx).unwrap() else {
        panic!()
    };
    assert_eq!((f.sequence, f.base, f.rects), (1, 0, vec![m.screen()]));
    assert!(f.pixels == reference(m, 1));
    v.send(&mut rx, &Message::Ack(1)).unwrap();
    v.send(&mut rx, &Message::Close).unwrap();
    worker.join().unwrap().unwrap();
}
