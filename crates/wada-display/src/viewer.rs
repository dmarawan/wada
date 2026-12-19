mod graphics;
mod shortcuts;
use anyhow::{Context, Result, ensure};
use graphics::Graphics;
use std::{
    io::{self, Read, Write},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};
use wada_core::{
    display::{Message, Mode, PORT, Session, Side},
    guid::Guid,
    host::{hyperv::shared, windows::hvsock},
};
use windows::{
    Win32::{
        Foundation::{D2DERR_RECREATE_TARGET, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::{
            Direct3D::*,
            Dxgi::{DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET},
            Gdi::{BLACK_BRUSH, GetStockObject, HBRUSH},
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            HiDpi::*,
            Input::KeyboardAndMouse::{GetKeyState, ReleaseCapture, SetCapture, VK_F4, VK_MENU},
            WindowsAndMessaging::*,
        },
    },
    core::w,
};

/// What the window saw, in the order it saw it. Only the focused window
/// gets input, including the shortcuts Windows normally consumes.
enum Event {
    Focus(bool),
    Key { code: u16, pressed: bool },
    Move { x: i32, y: i32 },
    Button { code: u16, pressed: bool },
    Wheel { horizontal: bool, value: i32 },
}

static EVENTS: OnceLock<SyncSender<Event>> = OnceLock::new();
// A full queue means the worker stopped draining. Releases would be lost,
// so the worker ends the session instead of guessing.
static OVERFLOW: AtomicBool = AtomicBool::new(false);
// Nothing queues while the viewer waits for the guest to connect.
static ACTIVE: AtomicBool = AtomicBool::new(false);

fn post(event: Event) {
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    if let Some(tx) = EVENTS.get()
        && let Err(TrySendError::Full(_)) = tx.try_send(event)
    {
        OVERFLOW.store(true, Ordering::Relaxed);
    }
}

fn button(msg: u32, w: WPARAM) -> Option<(u16, bool)> {
    Some(match msg {
        WM_LBUTTONDOWN | WM_LBUTTONUP => (0x110, msg == WM_LBUTTONDOWN),
        WM_RBUTTONDOWN | WM_RBUTTONUP => (0x111, msg == WM_RBUTTONDOWN),
        WM_MBUTTONDOWN | WM_MBUTTONUP => (0x112, msg == WM_MBUTTONDOWN),
        WM_XBUTTONDOWN | WM_XBUTTONUP => (
            match (w.0 >> 16) as u16 {
                1 => 0x113, // BTN_SIDE
                2 => 0x114, // BTN_EXTRA
                _ => return None,
            },
            msg == WM_XBUTTONDOWN,
        ),
        _ => return None,
    })
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // Client coordinates are signed 16-bit values while the mouse is captured.
    let at = || Event::Move {
        x: (l.0 & 0xffff) as i16 as i32,
        y: ((l.0 >> 16) & 0xffff) as i16 as i32,
    };
    // SAFETY: Windows supplies the window procedure arguments.
    unsafe {
        match msg {
            WM_DESTROY => {
                shortcuts::release();
                PostQuitMessage(0);
                return LRESULT(0);
            }
            WM_SETFOCUS | WM_KILLFOCUS => {
                if msg == WM_KILLFOCUS {
                    shortcuts::release();
                    let _ = ReleaseCapture();
                }
                post(Event::Focus(msg == WM_SETFOCUS));
            }
            WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
                let pressed = matches!(msg, WM_KEYDOWN | WM_SYSKEYDOWN);
                // F12 stays local even if a hook cannot intercept shortcuts.
                if w.0 == usize::from(windows::Win32::UI::Input::KeyboardAndMouse::VK_F12.0) {
                    if pressed {
                        shortcuts::release();
                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                    }
                    return LRESULT(0);
                }
                // Bit 30 marks auto-repeat. The guest repeats keys itself.
                let repeat = l.0 >> 30 & 1 == 1;
                let scan = (l.0 >> 16 & 0xff) as u8;
                if let Some(code) = crate::keymap::evdev(scan, l.0 >> 24 & 1 == 1)
                    && !(pressed && repeat)
                {
                    post(Event::Key { code, pressed });
                }
                // Keep Alt+F4 for closing the window, but don't let a lone
                // Alt open the system menu and swallow the next key.
                let alt_f4 = w.0 == usize::from(VK_F4.0) && GetKeyState(VK_MENU.0.into()) < 0;
                if matches!(msg, WM_SYSKEYDOWN | WM_SYSKEYUP) && !alt_f4 {
                    return LRESULT(0);
                }
            }
            WM_MOUSEMOVE => post(at()),
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => post(Event::Wheel {
                horizontal: msg == WM_MOUSEHWHEEL,
                value: i32::from((w.0 >> 16) as u16 as i16),
            }),
            _ => {
                if let Some((code, pressed)) = button(msg, w) {
                    post(at());
                    post(Event::Button { code, pressed });
                    // Keep receiving the release if it happens outside.
                    if pressed {
                        SetCapture(hwnd);
                    } else if w.0 & 0x73 == 0 {
                        let _ = ReleaseCapture();
                    }
                    return LRESULT(0);
                }
            }
        }
        DefWindowProcW(hwnd, msg, w, l)
    }
}

fn window(mode: Mode, visible: bool) -> Result<HWND> {
    // SAFETY: The class and title strings and callback have static lifetime.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let instance = GetModuleHandleW(None)?.into();
        let class = WNDCLASSW {
            hInstance: instance,
            lpfnWndProc: Some(proc),
            lpszClassName: w!("WadaDisplay"),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            // Black, not white, while no picture has arrived.
            hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0),
            ..Default::default()
        };
        ensure!(RegisterClassW(&class) != 0, "cannot register viewer window");
        let style = WS_OVERLAPPEDWINDOW;
        let mut rect = RECT {
            right: mode.width as i32,
            bottom: mode.height as i32,
            ..Default::default()
        };
        AdjustWindowRectExForDpi(
            &mut rect,
            style,
            false,
            WINDOW_EX_STYLE(0),
            GetDpiForSystem(),
        )?;
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class.lpszClassName,
            w!("Wada display — F12 releases keyboard and minimizes"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            None,
            None,
            Some(instance),
            None,
        )?;
        if visible {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        Ok(hwnd)
    }
}

// Query the display containing the largest area of this window, even
// after a move that leaves the client size unchanged. Never change the
// Windows mode. 0 and 1 are driver defaults, not useful refresh rates.
fn refresh(hwnd: HWND) -> u32 {
    use windows::Win32::Graphics::Gdi::*;
    let mut monitor = MONITORINFOEXW::default();
    monitor.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
    let mut mode = DEVMODEW {
        dmSize: size_of::<DEVMODEW>() as u16,
        ..Default::default()
    };
    // SAFETY: Both structures have the requested sizes. The device
    // name is owned by monitor until the query returns.
    unsafe {
        let handle = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if GetMonitorInfoW(handle, &mut monitor.monitorInfo).as_bool()
            && EnumDisplaySettingsW(
                windows::core::PCWSTR(monitor.szDevice.as_ptr()),
                ENUM_CURRENT_SETTINGS,
                &mut mode,
            )
            .as_bool()
        {
            return mode.dmDisplayFrequency;
        }
    }
    60
}

fn size(hwnd: HWND) -> Result<Option<(u32, u32)>> {
    let mut r = RECT::default();
    // SAFETY: Only query the window and check errors if it was closed.
    unsafe {
        GetClientRect(hwnd, &mut r)?;
        if IsIconic(hwnd).as_bool() || r.right <= 0 || r.bottom <= 0 {
            return Ok(None);
        }
    }
    Ok(Some((r.right as u32, r.bottom as u32)))
}

// A blocked peer must unwind only display(), so the same process keeps
// its HWND and VM-checked listener. Bound both directions, including a
// peer that leaves half a header on the wire or stops taking receipts.
struct Connection(hvsock::Stream);

fn stalled() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "display connection stalled")
}

impl Connection {
    fn transfer(
        &mut self,
        wait: fn(&hvsock::Stream, i32) -> io::Result<bool>,
        mut transfer: impl FnMut(&mut hvsock::Stream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match transfer(&mut self.0) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                result => return result,
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis();
            if remaining == 0 || !wait(&self.0, remaining as i32)? {
                return Err(stalled());
            }
        }
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.transfer(hvsock::Stream::readable, |s| s.read(buf))
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transfer(hvsock::Stream::writable, |s| s.write(buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn device(hwnd: HWND) -> Result<Graphics> {
    Graphics::new(hwnd, D3D_DRIVER_TYPE_HARDWARE).or_else(|err| {
        eprintln!("Hardware presenter unavailable ({err}), using WARP");
        Graphics::new(hwnd, D3D_DRIVER_TYPE_WARP)
    })
}

fn device_lost(err: &anyhow::Error) -> bool {
    err.downcast_ref::<windows::core::Error>().is_some_and(|e| {
        matches!(
            e.code(),
            D2DERR_RECREATE_TARGET | DXGI_ERROR_DEVICE_REMOVED | DXGI_ERROR_DEVICE_RESET
        )
    })
}

/// Viewer-side input state that outlives single messages.
#[derive(Default)]
struct Input {
    want_focus: bool,
    inside: bool,
}

impl Input {
    // Follow the window's focus whenever the protocol allows it, so focus
    // returns by itself after a resize once the new image is up.
    fn sync(&self, v: &mut Session, out: &mut impl Write) -> Result<()> {
        if self.want_focus != v.focused() {
            let msg = Message::Focus(self.want_focus);
            if v.allows(&msg) {
                v.send(out, &msg)?;
            }
        }
        Ok(())
    }

    fn handle(
        &mut self,
        event: Event,
        v: &mut Session,
        out: &mut impl Write,
        hwnd: HWND,
    ) -> Result<()> {
        let msg = match event {
            Event::Focus(f) => {
                self.want_focus = f;
                return self.sync(v, out);
            }
            Event::Move { x, y } => {
                let (Some(mode), Some((w, h))) = (v.mode(), size(hwnd)?) else {
                    return Ok(());
                };
                let Some((x, y)) = crate::keymap::pointer(mode, w, h, x, y) else {
                    self.inside = false;
                    return Ok(());
                };
                self.inside = true;
                Message::Pointer { x, y }
            }
            // Clicks in the bars do nothing. Their releases still pass,
            // since the session drops a release for a button that is up.
            Event::Button { pressed: true, .. } if !self.inside => return Ok(()),
            Event::Button { code, pressed } => Message::Button { code, pressed },
            Event::Key { code, pressed } => Message::Key { code, pressed },
            Event::Wheel { horizontal, value } => Message::Wheel {
                horizontal,
                value: value.clamp(
                    -wada_core::display::MAX_WHEEL,
                    wada_core::display::MAX_WHEEL,
                ),
            },
        };
        // Input is dropped, not queued, while the session can't take it.
        if v.allows(&msg) {
            v.send(out, &msg)?;
        }
        Ok(())
    }
}

fn display(
    socket: hvsock::Stream,
    events: &Receiver<Event>,
    hwnd: HWND,
    mode: Mode,
    measure: bool,
) -> Result<()> {
    use crate::resize::{Resize, fit};

    socket.set_nonblocking(true)?;
    let mut stream = Connection(socket);
    let mut graphics = device(hwnd)?;
    let mut recovering = false;
    let mut v = Session::new(Side::Viewer);
    // A reconnect starts at the window's current size.
    let mut hz = if measure { mode.hz } else { refresh(hwnd) };
    let mut sampled = Instant::now();
    let mut previous = size(hwnd)?;
    let hello = match (measure, previous) {
        (false, Some(client)) => fit(client, hz),
        _ => mode,
    };
    let mut age = (measure || std::env::var("WADA_FRAME_AGE").as_deref() == Ok("1"))
        .then(|| crate::timing::Age::calibrate(&mut v, &mut stream))
        .transpose()?;
    v.send(&mut stream, &Message::Hello(hello))?;
    // SAFETY: Only compares window handles.
    let foreground = unsafe { GetForegroundWindow() } == hwnd;
    let mut input = Input {
        want_focus: foreground,
        inside: false,
    };
    ACTIVE.store(true, Ordering::Relaxed);
    let mut resize = Resize::new(hello, Instant::now());
    let mut awaiting_mode = None;
    let mut hidden = false;
    let mut start = Instant::now();
    let mut bytes = 0;
    loop {
        ensure!(
            !OVERFLOW.load(Ordering::Relaxed),
            "the window produced input faster than the guest took it"
        );
        // Coalesce motion, keeping it ordered against everything else.
        let mut moved = None;
        while let Ok(event) = events.try_recv() {
            if let Event::Move { .. } = event {
                moved = Some(event);
                continue;
            }
            if let Some(m) = moved.take() {
                input.handle(m, &mut v, &mut stream, hwnd)?;
            }
            input.handle(event, &mut v, &mut stream, hwnd)?;
        }
        if let Some(m) = moved {
            input.handle(m, &mut v, &mut stream, hwnd)?;
        }
        input.sync(&mut v, &mut stream)?;
        shortcuts::INTERACTIVE.store(v.focused(), Ordering::Release);

        let current = size(hwnd)?;
        if hidden && current.is_some() && v.allows(&Message::Visibility(true)) {
            v.send(&mut stream, &Message::Visibility(true))?;
            hidden = false;
        }
        if let (Some((w, h)), false) = (current, measure) {
            if previous != current {
                previous = current;
                // Rescale the picture we have while the guest catches up.
                if graphics.has_image() {
                    graphics.present(w, h)?;
                }
            }
            // Display enumeration can be expensive on the presentation path.
            if sampled.elapsed() >= Duration::from_millis(500) {
                hz = refresh(hwnd);
                sampled = Instant::now();
            }
            let desired = fit((w, h), hz);
            let msg = Message::Resize(desired);
            if resize.settled(desired, Instant::now())
                && v.mode() != Some(desired)
                && v.allows(&msg)
            {
                v.send(&mut stream, &msg)?;
            }
        }

        // Keep draining input during mode changes. Allow the guest its
        // five-second mode deadline plus time to report the result.
        // An idle desktop owes no frame and can wait indefinitely.
        if v.mode().is_none() || v.pending().is_some() {
            awaiting_mode.get_or_insert_with(Instant::now);
        }
        if !stream.0.readable(10)? {
            if awaiting_mode.is_some_and(|t| t.elapsed() >= Duration::from_secs(7)) {
                return Err(stalled().into());
            }
            continue;
        }
        let frame = match v.receive(&mut stream)? {
            Message::Close => return Ok(()),
            Message::Ready(_) | Message::Configured(_) => {
                awaiting_mode = None;
                if let Some(age) = &mut age {
                    age.reset();
                }
                start = Instant::now();
                bytes = 0;
                input.inside = false;
                if let Some(m) = v.mode() {
                    println!("Guest output {}x{} at {} Hz", m.width, m.height, m.hz);
                }
                continue;
            }
            Message::Frame(f) => f,
            _ => anyhow::bail!("unexpected viewer message"),
        };
        let mode = v.mode().context("missing output")?;
        let Some((w, h)) = size(hwnd)? else {
            // Hiding is only allowed with a frame outstanding, so it can
            // never cross one.
            v.send(&mut stream, &Message::Visibility(false))?;
            v.send(&mut stream, &Message::Refresh(frame.sequence))?;
            graphics.invalidate();
            hidden = true;
            continue;
        };
        let presented = graphics.upload(mode, &frame).and_then(|valid| {
            if valid {
                graphics.present(w, h)?;
            }
            Ok(valid)
        });
        match presented {
            Ok(true) => recovering = false,
            Ok(false) => {
                v.send(&mut stream, &Message::Refresh(frame.sequence))?;
                continue;
            }
            Err(err) if !recovering && device_lost(&err) => {
                // Only one flip swapchain can own this HWND. Drop the old
                // device first, then obtain a fresh base before the next flip.
                drop(graphics);
                graphics = device(hwnd)?;
                recovering = true;
                v.send(&mut stream, &Message::Refresh(frame.sequence))?;
                continue;
            }
            Err(err) => return Err(err),
        }
        if let Some(age) = &mut age {
            age.record(mode, frame.captured_ns);
        }
        if measure {
            bytes += frame.pixels.len();
            crate::report(mode, frame.sequence, &mut bytes, &mut start);
            if frame.sequence == 2 * crate::PHASE {
                if mode.height == 1080 {
                    v.send(&mut stream, &Message::Close)?;
                    return Ok(());
                }
                v.send(
                    &mut stream,
                    &Message::Resize(Mode {
                        width: 1920,
                        height: 1080,
                        hz: 60,
                    }),
                )?;
            }
        }
        v.send(&mut stream, &Message::Ack(frame.sequence))?;
    }
}

pub fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let vm: Guid = args
        .next()
        .context("usage: wada-display <VM-ID> [720|1080|measure]")?
        .parse()?;
    ensure!(!vm.is_zero(), "specify an exact VM ID");
    let option = args.next();
    let measure = option.as_deref() == Some("measure");
    let (width, height) = match option.as_deref() {
        None | Some("720" | "measure") => (1280, 720),
        Some("1080") => (1920, 1080),
        _ => anyhow::bail!("expected 720, 1080 or measure"),
    };
    let mode = Mode {
        width,
        height,
        hz: 60,
    };
    let listener = hvsock::Listener::bind(vm, shared::service_id(PORT))?;
    let (tx, events) = sync_channel(1024);
    let _ = EVENTS.set(tx);
    let hwnd = window(mode, true)?;
    let handle = hwnd.0 as usize;
    // Keep accepting, socket reads and presentation off the message pump.
    // One guest at a time. A second connection waits in the backlog until
    // the first ends, and a guest that goes away can connect again while
    // the window stays open.
    let worker = thread::spawn(move || -> Result<()> {
        loop {
            let stream = listener.accept()?;
            let hwnd = HWND(handle as _);
            let result = display(stream, &events, hwnd, mode, measure);
            shortcuts::INTERACTIVE.store(false, Ordering::Release);
            ACTIVE.store(false, Ordering::Relaxed);
            let timeout = result.as_ref().is_err_and(|err| {
                err.chain().any(|cause| {
                    cause
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::TimedOut)
                })
            });
            if measure && !timeout {
                return result;
            }
            if measure {
                println!("Stalled display connection retired");
            }
            match result {
                Ok(()) => println!("Linux closed the display; waiting for it to connect again."),
                Err(err) => eprintln!("Display connection ended: {err:#}; waiting for Linux."),
            }
            while events.try_recv().is_ok() {}
            OVERFLOW.store(false, Ordering::Relaxed);
        }
    });
    // SAFETY: Only the creating thread pumps messages for this window.
    unsafe {
        let _shortcuts = shortcuts::Guard;
        let mut msg = MSG::default();
        while !worker.is_finished() {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    return Ok(());
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            shortcuts::sync(hwnd)?;
            thread::sleep(Duration::from_millis(5));
        }
    }
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("viewer worker panicked"))?
}
