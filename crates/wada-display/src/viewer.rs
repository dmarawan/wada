mod graphics;
use anyhow::{Context, Result, ensure};
use graphics::Graphics;
use std::{
    io::{Read, Write},
    sync::{Arc, Mutex},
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
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{HiDpi::*, WindowsAndMessaging::*},
    },
    core::w,
};

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: Windows supplies the window procedure arguments.
    unsafe {
        if msg == WM_DESTROY {
            PostQuitMessage(0);
            return LRESULT(0);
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
            w!("Wada display"),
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

// hvsock is shared with disk service. Keep the display-only timeout
// out of that API. The window thread can end this standalone process
// even if a partial receive blocks the worker indefinitely.
#[derive(Clone, Default)]
struct Watch(Arc<Mutex<Option<Instant>>>);

impl Watch {
    fn mark(&self, active: bool) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = active.then(Instant::now);
    }
    fn stalled(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(5))
    }
}

struct Connection {
    stream: hvsock::Stream,
    watch: Watch,
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.stream.read(buf)?;
        self.watch.mark(true);
        Ok(n)
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.watch.mark(true);
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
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

fn display(mut stream: Connection, hwnd: HWND, mode: Mode, measure: bool) -> Result<()> {
    let mut graphics = device(hwnd)?;
    let mut recovering = false;
    let mut v = Session::new(Side::Viewer);
    v.send(&mut stream, &Message::Hello(mode))?;
    let mut previous = size(hwnd)?;
    let mut changed = None;
    let mut start = Instant::now();
    let mut bytes = 0;
    loop {
        // There is no deadline on the first byte of an idle frame.
        if v.mode().is_some() {
            stream.watch.mark(false);
        }
        let frame = match v.receive(&mut stream)? {
            Message::Close => return Ok(()),
            Message::Ready(_) | Message::Configured(_) => {
                start = Instant::now();
                bytes = 0;
                continue;
            }
            Message::Frame(f) => f,
            _ => anyhow::bail!("unexpected viewer message"),
        };
        let mode = v.mode().context("missing output")?;
        let Some((w, h)) = size(hwnd)? else {
            v.send(&mut stream, &Message::Visibility(false))?;
            v.send(&mut stream, &Message::Refresh(frame.sequence))?;
            graphics.invalidate();
            stream.watch.mark(false);
            while size(hwnd)?.is_none() {
                thread::sleep(Duration::from_millis(50));
            }
            v.send(&mut stream, &Message::Visibility(true))?;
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
            v.send(&mut stream, &Message::Ack(frame.sequence))?;
            continue;
        }
        // Send resize before returning credit so there is no race with
        // another old-generation frame. Keep scaling during live sizing.
        if previous != Some((w, h)) {
            previous = Some((w, h));
            changed = Some(Instant::now());
        }
        let desired = Mode {
            width: w.clamp(320, 1920),
            height: h.clamp(200, 1080),
            hz: mode.hz,
        };
        if desired != mode && changed.is_some_and(|t| t.elapsed() >= Duration::from_millis(150)) {
            v.send(&mut stream, &Message::Resize(desired))?;
            changed = None;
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
    let hwnd = window(mode, true)?;
    let handle = hwnd.0 as usize;
    // Keep accepting, socket reads and presentation off the message pump.
    let watch = Watch::default();
    let worker_watch = watch.clone();
    let worker = thread::spawn(move || -> Result<()> {
        let stream = listener.accept()?;
        thread::spawn(move || {
            while let Ok(extra) = listener.accept() {
                drop(extra)
            }
        });
        let hwnd = HWND(handle as _);
        display(
            Connection {
                stream,
                watch: worker_watch,
            },
            hwnd,
            mode,
            measure,
        )
    });
    // SAFETY: Only the creating thread pumps messages for this window.
    unsafe {
        let mut msg = MSG::default();
        while !worker.is_finished() {
            ensure!(!watch.stalled(), "display connection stalled");
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    return Ok(());
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    worker
        .join()
        .map_err(|_| anyhow::anyhow!("viewer worker panicked"))?
}
