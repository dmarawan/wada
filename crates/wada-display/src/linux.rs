use crate::grid;
use anyhow::{Context, Result, bail};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd},
        unix::net::UnixStream,
    },
    thread,
    time::{Duration, Instant},
};
use wada_core::display::{Message, Mode, PORT, Session, Side};

fn connect() -> io::Result<File> {
    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as _,
        svm_reserved1: 0,
        svm_port: PORT,
        svm_cid: libc::VMADDR_CID_HOST,
        svm_zero: [0; 4],
    };
    // SAFETY: File takes sole ownership of a new descriptor. The fully
    // initialized address and timeout remain live for each syscall.
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        let timeout = libc::timeval {
            tv_sec: 5,
            tv_usec: 0,
        };
        for option in [libc::SO_SNDTIMEO, libc::SO_RCVTIMEO] {
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                (&raw const timeout).cast(),
                size_of_val(&timeout) as _,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        if libc::connect(fd, (&raw const addr).cast(), size_of_val(&addr) as _) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(file)
    }
}

// Idle and hidden outputs can wait for the viewer indefinitely. Leave the
// normal five-second socket timeout in place for a partial message.
pub fn readable(stream: &impl AsFd, timeout_ms: i32) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: stream.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: One live borrowed descriptor and one writable poll entry.
    match unsafe { libc::poll(&mut entry, 1, timeout_ms) } {
        n if n < 0 => Err(io::Error::last_os_error()),
        n => Ok(n > 0),
    }
}

// With pauses the square stops for a second every five, so an idle guest
// still answers Resize and input.
fn clock(pauses: bool) -> impl FnMut(Mode) -> Option<u64> {
    let mut next = Instant::now();
    let mut tick = 0;
    let mut periods = 0u64;
    move |m| {
        let period = Duration::from_secs_f64(1.0 / m.hz as f64);
        next += period;
        thread::sleep(next.saturating_duration_since(Instant::now()));
        let missed = next.elapsed().as_nanos() / period.as_nanos();
        next += period.mul_f64(missed as f64);
        periods += 1 + missed as u64;
        if pauses && periods % (5 * m.hz as u64) < m.hz as u64 {
            return None;
        }
        tick += 1 + missed as u64;
        Some(tick)
    }
}

fn log(input: grid::Input) {
    if !input.released.is_empty() {
        eprintln!("released {:?}", input.released);
    }
    if !matches!(
        input.message,
        Message::Ack(_) | Message::Refresh(_) | Message::Resize(_) | Message::Visibility(_)
    ) {
        eprintln!("{:?}", input.message);
    }
}

// Measure the same paced sender and protocol on AF_UNIX. Include CPU
// reconstruction and receipts. This does not measure Hyper-V or D3D.
fn bench(mode: Mode) -> Result<()> {
    let (mut rx, tx) = UnixStream::pair()?;
    let worker = thread::spawn(move || grid::serve(tx, clock(false), |_| ()));
    let mut v = Session::new(Side::Viewer);
    let mut age = crate::timing::Age::calibrate(&mut v, &mut rx)?;
    v.send(&mut rx, &Message::Hello(mode))?;
    let mut image = vec![0; (mode.width * mode.height * 4) as usize];
    loop {
        match v.receive(&mut rx)? {
            Message::Ready(_) => continue,
            Message::Frame(frame) => {
                let mut src = frame.pixels.as_slice();
                for r in frame.rects {
                    for y in r.y..r.y + r.height {
                        let dst = ((y * mode.width + r.x) * 4) as usize;
                        let n = (r.width * 4) as usize;
                        image[dst..dst + n].copy_from_slice(&src[..n]);
                        src = &src[n..];
                    }
                }
                std::hint::black_box(&image);
                age.record(mode, frame.captured_ns);
                if frame.sequence > 2 * crate::PHASE {
                    v.send(&mut rx, &Message::Close)?;
                    break;
                }
                v.send(&mut rx, &Message::Ack(frame.sequence))?;
            }
            _ => bail!("unexpected benchmark message"),
        }
    }
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("sender panicked"))?
}

// Hyprland's main keyboard layout, so typed text matches the desktop.
fn layout() -> (String, String) {
    let found = std::process::Command::new("hyprctl")
        .args(["-j", "devices"])
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .and_then(|v| {
            let keyboards = v.get("keyboards")?.as_array()?.clone();
            let k = keyboards
                .iter()
                .find(|k| k.get("main").and_then(|m| m.as_bool()) == Some(true))
                .or(keyboards.first())?
                .clone();
            Some((
                k.get("layout")?.as_str()?.to_owned(),
                k.get("variant")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
            ))
        });
    found.unwrap_or(("us".into(), String::new()))
}

/// Serve the desktop to the Wada window until stopped. Each time a viewer
/// goes away the session is locked, so the next one starts at the lock
/// screen.
fn session(args: &[String]) -> Result<()> {
    let mut output = "WADA-1".to_owned();
    let mut lock = Some("loginctl lock-session".to_owned());
    let (mut layout, mut variant) = layout();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().context("missing value");
        match a.as_str() {
            "--output" => output = value()?,
            "--layout" => layout = value()?,
            "--variant" => variant = value()?,
            "--lock" => lock = Some(value()?),
            "--no-lock" => lock = None,
            _ => bail!("unknown option {a}"),
        }
    }
    let create = std::env::var_os("HYPRLAND_INSTANCE_SIGNATURE").map(|_| {
        ["hyprctl", "output", "create", "headless", &output]
            .map(String::from)
            .to_vec()
    });
    let keymap = crate::wayland::keymap(&layout, &variant)?;
    let mut desktop = crate::wayland::Desktop::connect(&output, create.as_deref(), &keymap)?;
    eprintln!("Serving {output} to the Wada window. Stop with Ctrl+C.");
    let mut delay = Duration::from_secs(1);
    loop {
        let Ok(stream) = connect() else {
            thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_secs(10));
            continue;
        };
        delay = Duration::from_secs(1);
        eprintln!("Wada window connected.");
        if let Err(err) = desktop.serve(stream) {
            eprintln!("Wada window disconnected: {err:#}");
        }
        if let Some(cmd) = &lock {
            let status = std::process::Command::new("sh").args(["-c", cmd]).status();
            if !status.is_ok_and(|s| s.success()) {
                bail!("could not lock the session with `{cmd}`, stopping");
            }
        }
    }
}

/// Succeeds if the Wada window on Windows is waiting for this Linux. The
/// session wrapper asks this before it starts the headless GPU desktop,
/// which only that window shows.
fn probe() -> Result<()> {
    let mut stream = connect().context("no Wada display window is waiting")?;
    let mut guest = Session::new(Side::Guest);
    match crate::timing::hello(&mut guest, &mut stream)? {
        Message::Hello(_) => {}
        other => bail!("the Wada window sent {other:?} instead of Hello"),
    }
    // Close, so the window simply waits for the session that follows.
    guest.send(&mut stream, &Message::Close)?;
    Ok(())
}

pub fn run() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("send") => {
            let scenario = std::env::args().nth(2);
            if scenario.as_deref() == Some("stall") {
                // The diskless fixture leaves a reply unfinished past the
                // viewer's deadline. The same window must accept the grid.
                let mut partial = connect()?;
                // Start the stall after the viewer has initialized D3D.
                partial.read_exact(&mut [0; 16])?;
                partial.write_all(&[1])?;
                thread::sleep(Duration::from_secs(7));
            }
            grid::serve(
                connect().context("connecting to host CID 2 on the Wada display port")?,
                clock(scenario.as_deref() == Some("pauses")),
                log,
            )
        }
        Some("bench") => {
            println!("AF_UNIX local stream with CPU receiver, paced at 60 Hz");
            for (width, height) in [(1280, 720), (1920, 1080)] {
                bench(Mode {
                    width,
                    height,
                    hz: 60,
                })?;
            }
            Ok(())
        }
        Some("gpu-probe") => crate::gpu::run_cli(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("session") => session(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("probe") => probe(),
        _ => bail!(
            "usage: wada-display session [options] | probe | gpu-probe | send [pauses|stall] | bench"
        ),
    }
}
