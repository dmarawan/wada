//! Guest side for a running Wayland session. Hyprland draws one more
//! output, Wada copies it out with wlr-screencopy and plays the viewer's
//! input back through virtual keyboard and pointer devices. This works with
//! stock Hyprland and composites wherever Hyprland does.
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::{Read, Write},
    os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    process::Command,
    ptr::NonNull,
    time::{Duration, Instant},
};
use wada_core::display::{Frame, Message, Mode, Rect, Session, Side};
use wayland_client::{
    Connection, Dispatch, EventQueue, QueueHandle, WEnum, delegate_noop, event_created_child,
    globals::{GlobalList, GlobalListContents, registry_queue_init},
    protocol::{wl_buffer, wl_output, wl_pointer, wl_registry, wl_seat, wl_shm, wl_shm_pool},
};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
};
use wayland_protocols_wlr::{
    output_management::v1::client::{
        zwlr_output_configuration_head_v1::ZwlrOutputConfigurationHeadV1,
        zwlr_output_configuration_v1::{self, ZwlrOutputConfigurationV1},
        zwlr_output_head_v1::{self, ZwlrOutputHeadV1},
        zwlr_output_manager_v1::{self, ZwlrOutputManagerV1},
        zwlr_output_mode_v1::ZwlrOutputModeV1,
    },
    screencopy::v1::client::{
        zwlr_screencopy_frame_v1::{self, ZwlrScreencopyFrameV1},
        zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1,
    },
    virtual_pointer::v1::client::{
        zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
        zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
    },
};

struct Output {
    wl: wl_output::WlOutput,
    name: Option<String>,
    size: (i32, i32),
    refresh: i32,
}

#[derive(Default)]
struct Capture {
    format: Option<(wl_shm::Format, u32, u32, u32)>,
    buffer_done: bool,
    copying: bool,
    y_invert: bool,
    damage: Option<Rect>,
    ready: bool,
    captured_ns: u64,
    failed: bool,
}

#[derive(Default)]
struct State {
    outputs: Vec<Output>,
    heads: Vec<(ZwlrOutputHeadV1, Option<String>, bool)>,
    serial: Option<u32>,
    applied: Option<bool>,
    capture: Capture,
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<wl_output::WlOutput, usize> for State {
    fn event(
        s: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        i: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            wl_output::Event::Name { name } => s.outputs[*i].name = Some(name),
            wl_output::Event::Mode {
                flags: WEnum::Value(f),
                width,
                height,
                refresh,
            } if f.contains(wl_output::Mode::Current) => {
                s.outputs[*i].size = (width, height);
                s.outputs[*i].refresh = refresh;
            }
            _ => (),
        }
    }
}

impl Dispatch<ZwlrOutputManagerV1, ()> for State {
    fn event(
        s: &mut Self,
        _: &ZwlrOutputManagerV1,
        event: zwlr_output_manager_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_output_manager_v1::Event::Head { head } => s.heads.push((head, None, false)),
            zwlr_output_manager_v1::Event::Done { serial } => s.serial = Some(serial),
            _ => (),
        }
    }
    event_created_child!(State, ZwlrOutputManagerV1, [
        zwlr_output_manager_v1::EVT_HEAD_OPCODE => (ZwlrOutputHeadV1, ()),
    ]);
}

impl Dispatch<ZwlrOutputHeadV1, ()> for State {
    fn event(
        s: &mut Self,
        head: &ZwlrOutputHeadV1,
        event: zwlr_output_head_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match event {
            zwlr_output_head_v1::Event::Name { name } => {
                if let Some(h) = s.heads.iter_mut().find(|(h, ..)| h == head) {
                    h.1 = Some(name);
                }
            }
            zwlr_output_head_v1::Event::Enabled { enabled } => {
                if let Some(h) = s.heads.iter_mut().find(|(h, ..)| h == head) {
                    h.2 = enabled != 0;
                }
            }
            zwlr_output_head_v1::Event::Finished => s.heads.retain(|(h, ..)| h != head),
            _ => (),
        }
    }
    event_created_child!(State, ZwlrOutputHeadV1, [
        zwlr_output_head_v1::EVT_MODE_OPCODE => (ZwlrOutputModeV1, ()),
    ]);
}

impl Dispatch<ZwlrOutputConfigurationV1, ()> for State {
    fn event(
        s: &mut Self,
        _: &ZwlrOutputConfigurationV1,
        event: zwlr_output_configuration_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        s.applied = Some(matches!(
            event,
            zwlr_output_configuration_v1::Event::Succeeded
        ));
    }
}

impl Dispatch<ZwlrScreencopyFrameV1, ()> for State {
    fn event(
        s: &mut Self,
        _: &ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let c = &mut s.capture;
        match event {
            zwlr_screencopy_frame_v1::Event::Buffer {
                format: WEnum::Value(format),
                width,
                height,
                stride,
            } => c.format = Some((format, width, height, stride)),
            zwlr_screencopy_frame_v1::Event::BufferDone => c.buffer_done = true,
            zwlr_screencopy_frame_v1::Event::Flags {
                flags: WEnum::Value(f),
            } => c.y_invert = f.contains(zwlr_screencopy_frame_v1::Flags::YInvert),
            zwlr_screencopy_frame_v1::Event::Damage {
                x,
                y,
                width,
                height,
            } => {
                let r = Rect {
                    x,
                    y,
                    width,
                    height,
                };
                c.damage = Some(c.damage.map_or(r, |d| union(d, r)));
            }
            zwlr_screencopy_frame_v1::Event::Ready { .. } => {
                // A damage request can wait for hours on a static desktop.
                // Start age when pixels become available, before packing.
                c.captured_ns = crate::timing::now();
                c.ready = true;
            }
            zwlr_screencopy_frame_v1::Event::Failed => c.failed = true,
            _ => (),
        }
    }
}

delegate_noop!(State: ignore wl_shm::WlShm);
delegate_noop!(State: ignore wl_seat::WlSeat);
delegate_noop!(State: ignore wl_buffer::WlBuffer);
delegate_noop!(State: ignore ZwlrOutputModeV1);
delegate_noop!(State: wl_shm_pool::WlShmPool);
delegate_noop!(State: ZwlrScreencopyManagerV1);
delegate_noop!(State: ZwlrOutputConfigurationHeadV1);
delegate_noop!(State: ZwlrVirtualPointerManagerV1);
delegate_noop!(State: ZwlrVirtualPointerV1);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);

fn union(a: Rect, b: Rect) -> Rect {
    let x = a.x.min(b.x);
    let y = a.y.min(b.y);
    Rect {
        x,
        y,
        width: (a.x + a.width).max(b.x + b.width) - x,
        height: (a.y + a.height).max(b.y + b.height) - y,
    }
}

// Damage is a compositor's hint. Clip it to the output and send one
// rectangle, which is disjoint by construction.
fn clip(r: Rect, m: Mode) -> Option<Rect> {
    let x = r.x.min(m.width);
    let y = r.y.min(m.height);
    let right = r.x.saturating_add(r.width).min(m.width);
    let bottom = r.y.saturating_add(r.height).min(m.height);
    (right > x && bottom > y).then_some(Rect {
        x,
        y,
        width: right - x,
        height: bottom - y,
    })
}

fn memfd(name: &std::ffi::CStr, len: usize) -> Result<OwnedFd> {
    // SAFETY: A new descriptor is owned by OwnedFd at once.
    let fd = unsafe {
        let fd = libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC);
        ensure!(fd >= 0, std::io::Error::last_os_error());
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY: The descriptor is live.
    ensure!(
        unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } == 0,
        std::io::Error::last_os_error()
    );
    Ok(fd)
}

/// One shared-memory buffer the compositor copies into.
struct Shm {
    key: (wl_shm::Format, u32, u32, u32),
    buffer: wl_buffer::WlBuffer,
    map: NonNull<u8>,
    len: usize,
}

impl Shm {
    fn new(
        shm: &wl_shm::WlShm,
        qh: &QueueHandle<State>,
        key: (wl_shm::Format, u32, u32, u32),
    ) -> Result<Self> {
        let (format, width, height, stride) = key;
        let len = stride as usize * height as usize;
        let fd = memfd(c"wada-display", len)?;
        // SAFETY: Map the whole file we just sized, shared with the compositor.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        ensure!(map != libc::MAP_FAILED, std::io::Error::last_os_error());
        let pool = shm.create_pool(fd.as_fd(), len as i32, qh, ());
        let buffer = pool.create_buffer(
            0,
            width as i32,
            height as i32,
            stride as i32,
            format,
            qh,
            (),
        );
        pool.destroy();
        Ok(Self {
            key,
            buffer,
            map: NonNull::new(map.cast()).context("null mapping")?,
            len,
        })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: The mapping lives as long as self. The compositor only
        // writes before Ready, and we read only after it.
        unsafe { std::slice::from_raw_parts(self.map.as_ptr(), self.len) }
    }
}

impl Drop for Shm {
    fn drop(&mut self) {
        self.buffer.destroy();
        // SAFETY: Unmap exactly what new() mapped.
        unsafe { libc::munmap(self.map.as_ptr().cast(), self.len) };
    }
}

/// The Wayland side. It outlives viewer connections, so a reconnecting
/// viewer finds the same output and devices.
pub struct Desktop {
    queue: EventQueue<State>,
    state: State,
    qh: QueueHandle<State>,
    output: usize,
    shm: wl_shm::WlShm,
    copier: ZwlrScreencopyManagerV1,
    heads: ZwlrOutputManagerV1,
    pointer: ZwlrVirtualPointerV1,
    keyboard: ZwpVirtualKeyboardV1,
    buffer: Option<Shm>,
    frame: Option<(ZwlrScreencopyFrameV1, u64, u64)>,
    start: Instant,
    mods: u32,
    locked: u32,
}

fn bind<I: wayland_client::Proxy + 'static>(
    globals: &GlobalList,
    qh: &QueueHandle<State>,
    versions: std::ops::RangeInclusive<u32>,
) -> Result<I>
where
    State: Dispatch<I, ()>,
{
    globals
        .bind(qh, versions, ())
        .with_context(|| format!("the compositor has no {}", I::interface().name))
}

impl Desktop {
    /// Connect to the session's compositor and find `output`. When it is
    /// missing, `create` is run once to make it, e.g. a Hyprland headless
    /// output.
    pub fn connect(output: &str, create: Option<&[String]>, keymap: &str) -> Result<Self> {
        let conn = Connection::connect_to_env().context("connecting to the Wayland session")?;
        let (globals, mut queue) = registry_queue_init::<State>(&conn)?;
        let qh = queue.handle();
        let mut state = State::default();
        let shm: wl_shm::WlShm = bind(&globals, &qh, 1..=1)?;
        let seat: wl_seat::WlSeat = bind(&globals, &qh, 1..=1)?;
        let copier: ZwlrScreencopyManagerV1 = bind(&globals, &qh, 1..=3)?;
        let heads: ZwlrOutputManagerV1 = bind(&globals, &qh, 1..=2)?;
        let pointers: ZwlrVirtualPointerManagerV1 = bind(&globals, &qh, 2..=2)?;
        let keyboards: ZwpVirtualKeyboardManagerV1 = bind(&globals, &qh, 1..=1)?;
        let registry = globals.registry().clone();
        let mut known = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut created = false;
        let index = loop {
            // Outputs come and go. Bind every wl_output we have not seen.
            let list = globals.contents().clone_list();
            for g in list.iter().filter(|g| g.interface == "wl_output") {
                if !known.contains(&g.name) {
                    known.push(g.name);
                    let i = state.outputs.len();
                    let wl = registry.bind(g.name, g.version.min(4), &qh, i);
                    state.outputs.push(Output {
                        wl,
                        name: None,
                        size: (0, 0),
                        refresh: 0,
                    });
                }
            }
            queue.roundtrip(&mut state)?;
            if let Some(i) = state
                .outputs
                .iter()
                .position(|o| o.name.as_deref() == Some(output))
            {
                break i;
            }
            ensure!(
                Instant::now() < deadline,
                "no output named {output} appeared"
            );
            if let (Some(cmd), false) = (create, created) {
                created = true;
                let status = Command::new(&cmd[0]).args(&cmd[1..]).status()?;
                ensure!(status.success(), "{} failed: {status}", cmd.join(" "));
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let pointer = pointers.create_virtual_pointer_with_output(
            Some(&seat),
            Some(&state.outputs[index].wl),
            &qh,
            (),
        );
        let keyboard = keyboards.create_virtual_keyboard(&seat, &qh, ());
        let mut text = keymap.as_bytes().to_vec();
        text.push(0);
        let fd = memfd(c"wada-keymap", text.len())?;
        std::fs::File::from(fd.try_clone()?).write_all(&text)?;
        keyboard.keymap(1, fd.as_fd(), text.len() as u32);
        queue.roundtrip(&mut state)?;
        Ok(Self {
            queue,
            state,
            qh,
            output: index,
            shm,
            copier,
            heads,
            pointer,
            keyboard,
            buffer: None,
            frame: None,
            start: Instant::now(),
            mods: 0,
            locked: 0,
        })
    }

    fn time(&self) -> u32 {
        self.start.elapsed().as_millis() as u32
    }

    /// Dispatch Wayland events, waiting up to `timeout_ms` for either the
    /// compositor or `other`. Returns whether `other` is readable.
    fn pump(&mut self, other: Option<BorrowedFd>, timeout_ms: i32) -> Result<bool> {
        self.queue.dispatch_pending(&mut self.state)?;
        self.queue.flush()?;
        let guard = loop {
            match self.queue.prepare_read() {
                Some(g) => break g,
                None => {
                    self.queue.dispatch_pending(&mut self.state)?;
                }
            }
        };
        let mut fds = vec![libc::pollfd {
            fd: guard.connection_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        if let Some(fd) = other {
            fds.push(libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // SAFETY: The entries point at live descriptors for this call.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, timeout_ms) };
        ensure!(n >= 0, std::io::Error::last_os_error());
        if fds[0].revents != 0 {
            match guard.read() {
                Ok(_) => (),
                Err(wayland_client::backend::WaylandError::Io(e))
                    if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        } else {
            drop(guard);
        }
        self.queue.dispatch_pending(&mut self.state)?;
        Ok(fds.get(1).is_some_and(|f| f.revents != 0))
    }

    fn wait(&mut self, what: &str, mut done: impl FnMut(&State) -> bool) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done(&self.state) {
            ensure!(Instant::now() < deadline, "timed out waiting for {what}");
            self.pump(None, 100)?;
        }
        Ok(())
    }

    /// Give the output exactly this mode at scale 1, so captured buffers
    /// match the viewer's pixels.
    fn configure(&mut self, m: Mode) -> Result<()> {
        self.cancel();
        // A cancelled damage copy may still have the old buffer. Never
        // reuse it in another generation, even when restoring the same size.
        self.buffer = None;
        let name = self.state.outputs[self.output].name.clone();
        for _ in 0..3 {
            self.queue.roundtrip(&mut self.state)?;
            let head = self
                .state
                .heads
                .iter()
                .find(|(_, n, _)| *n == name)
                .map(|(h, ..)| h.clone())
                .context("the output manager does not list the output")?;
            let serial = self.state.serial.context("no output manager serial")?;
            let config = self.heads.create_configuration(serial, &self.qh, ());
            // wlr-output-management requires every head exactly once.
            // Leave other enabled heads' properties untouched.
            for (other, _, enabled) in &self.state.heads {
                if *other != head {
                    if *enabled {
                        config.enable_head(other, &self.qh, ());
                    } else {
                        config.disable_head(other);
                    }
                }
            }
            let entry = config.enable_head(&head, &self.qh, ());
            entry.set_custom_mode(m.width as i32, m.height as i32, m.hz as i32 * 1000);
            entry.set_scale(1.0);
            config.apply();
            self.state.applied = None;
            // Hyprland can apply a mode without sending Succeeded right
            // away, so the output's own size decides. Failed still counts.
            let size = (m.width as i32, m.height as i32);
            let i = self.output;
            // A monitor move can change just refresh. wl_output reports
            // millihertz, or zero when the compositor has no timing data.
            let matches = |s: &State| {
                let o = &s.outputs[i];
                o.size == size && (o.refresh == 0 || o.refresh.abs_diff(m.hz as i32 * 1000) < 1000)
            };
            self.wait("the new output mode", |s| {
                matches(s) || s.applied.is_some_and(|ok| !ok)
            })?;
            config.destroy();
            if matches(&self.state) {
                return Ok(());
            }
        }
        bail!("the compositor refused {}x{}@{}", m.width, m.height, m.hz)
    }

    fn cancel(&mut self) {
        if let Some((frame, ..)) = self.frame.take() {
            frame.destroy();
        }
    }

    // A full image copies at once. A delta waits for the compositor to
    // report damage, so an unchanged desktop sends nothing.
    fn start_capture(&mut self, sequence: u64, base: u64) {
        self.state.capture = Capture::default();
        let frame =
            self.copier
                .capture_output(1, &self.state.outputs[self.output].wl, &self.qh, ());
        self.frame = Some((frame, sequence, base));
    }

    /// Advance the capture. Returns a frame once it is ready.
    fn poll_capture(&mut self, mode: Mode) -> Result<Option<Frame>> {
        let Some((frame, sequence, base)) = self.frame.clone() else {
            return Ok(None);
        };
        let c = &self.state.capture;
        if c.failed {
            bail!("the compositor could not copy the output");
        }
        let v3 = wayland_client::Proxy::version(&self.copier) >= 3;
        if let (false, Some(key), true) = (c.copying, c.format, c.buffer_done || !v3) {
            let (format, width, height, stride) = key;
            ensure!(
                matches!(format, wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888),
                "unsupported capture format {format:?}"
            );
            ensure!(
                (width, height) == (mode.width, mode.height) && stride >= width * 4,
                "the output is {width}x{height}, expected {}x{}",
                mode.width,
                mode.height
            );
            if self.buffer.as_ref().map(|b| b.key) != Some(key) {
                self.buffer = Some(Shm::new(&self.shm, &self.qh, key)?);
            }
            let buffer = &self.buffer.as_ref().unwrap().buffer;
            if base == 0 {
                frame.copy(buffer);
            } else {
                frame.copy_with_damage(buffer);
            }
            self.state.capture.copying = true;
            return Ok(None);
        }
        if !c.ready {
            return Ok(None);
        }
        let area = if base == 0 {
            mode.screen()
        } else {
            match c.damage.and_then(|d| clip(d, mode)) {
                Some(r) => r,
                None => mode.screen(),
            }
        };
        let (_, _, height, stride) = c.format.unwrap();
        let invert = c.y_invert;
        let captured_ns = c.captured_ns;
        self.cancel();
        let src = self.buffer.as_ref().unwrap().bytes();
        let mut pixels = Vec::with_capacity((area.width * area.height * 4) as usize);
        for y in area.y..area.y + area.height {
            let row = if invert { height - 1 - y } else { y };
            let at = (row * stride + area.x * 4) as usize;
            pixels.extend_from_slice(&src[at..at + (area.width * 4) as usize]);
        }
        // Xrgb leaves the fourth byte undefined, and the wire wants opaque.
        for p in pixels.as_chunks_mut::<4>().0 {
            p[3] = 255;
        }
        Ok(Some(Frame {
            captured_ns,
            sequence,
            base: if area == mode.screen() { 0 } else { base },
            rects: vec![area],
            pixels,
        }))
    }

    fn key(&mut self, code: u16, pressed: bool) {
        let t = self.time();
        self.keyboard.key(t, u32::from(code), u32::from(pressed));
        // Keep modifier state ourselves. Compositors differ on whether
        // they derive it from a virtual keyboard's keys.
        let bit = match code {
            42 | 54 => 1,    // Shift
            29 | 97 => 4,    // Control
            56 | 100 => 8,   // Alt
            125 | 126 => 64, // Super
            _ => 0,
        };
        if pressed {
            self.mods |= bit;
        } else {
            self.mods &= !bit;
        }
        if code == 58 && pressed {
            self.locked ^= 2; // Caps Lock
        }
        if bit != 0 || code == 58 {
            self.keyboard.modifiers(self.mods, 0, self.locked, 0);
        }
    }

    fn input(&mut self, msg: &Message, mode: Mode) {
        let t = self.time();
        match *msg {
            Message::Key { code, pressed } => self.key(code, pressed),
            Message::Pointer { x, y } => {
                self.pointer
                    .motion_absolute(t, x, y, mode.width, mode.height);
                self.pointer.frame();
            }
            Message::Button { code, pressed } => {
                let state = if pressed {
                    wl_pointer::ButtonState::Pressed
                } else {
                    wl_pointer::ButtonState::Released
                };
                self.pointer.button(t, u32::from(code), state);
                self.pointer.frame();
            }
            Message::Wheel { horizontal, value } => {
                // Wayland scrolls down for positive vertical values.
                let (axis, value) = if horizontal {
                    (wl_pointer::Axis::HorizontalScroll, value)
                } else {
                    (wl_pointer::Axis::VerticalScroll, -value)
                };
                self.pointer.axis_source(wl_pointer::AxisSource::Wheel);
                let steps = f64::from(value) / 120.0;
                if value % 120 == 0 {
                    self.pointer
                        .axis_discrete(t, axis, steps * 15.0, value / 120);
                } else {
                    self.pointer.axis(t, axis, steps * 15.0);
                }
                self.pointer.frame();
            }
            _ => (),
        }
    }

    fn release(&mut self, codes: &[u16]) {
        let t = self.time();
        for &code in codes {
            if wada_core::display::BUTTONS.contains(&code) {
                self.pointer
                    .button(t, u32::from(code), wl_pointer::ButtonState::Released);
                self.pointer.frame();
            } else {
                self.key(code, false);
            }
        }
    }

    /// Serve one viewer connection until it closes. Keys that were down
    /// are released whatever way the connection ends.
    pub fn serve(&mut self, mut stream: impl Read + Write + AsFd) -> Result<()> {
        let mut session = Session::new(Side::Guest);
        let result = self.run(&mut stream, &mut session);
        let held = session.held();
        self.release(&held);
        self.cancel();
        let _ = self.queue.flush();
        result
    }

    fn run(
        &mut self,
        stream: &mut (impl Read + Write + AsFd),
        session: &mut Session,
    ) -> Result<()> {
        let Message::Hello(mode) = crate::timing::hello(session, stream)? else {
            return Ok(());
        };
        self.configure(mode)?;
        session.send(stream, &Message::Ready(mode))?;
        loop {
            if let Some(m) = session.pending().filter(|_| !session.outstanding()) {
                self.configure(m)?;
                // A mode event can precede the compositor's first buffer.
                // Confirm only once we have the full new base in hand.
                self.start_capture(1, 0);
                let deadline = Instant::now() + Duration::from_secs(5);
                let base = loop {
                    if let Some(frame) = self.poll_capture(m)? {
                        break frame;
                    }
                    ensure!(Instant::now() < deadline, "no frame after resize");
                    self.pump(None, 100)?;
                };
                session.send(stream, &Message::Configured(m))?;
                // A minimize can retire the last old-size frame with
                // Refresh while Resize is pending. Wait for visibility
                // and capture afresh in that case.
                if session.credit().is_some() {
                    session.send(stream, &Message::Frame(base))?;
                }
                continue;
            }
            let mode = session.mode().context("no output mode")?;
            let capturing = self.frame.as_ref().map(|(_, s, b)| (*s, *b));
            match (session.credit(), capturing) {
                (Some((s, b)), None) => self.start_capture(s, b),
                // Drop a capture the session no longer has credit for.
                (credit, Some(c)) if credit != Some(c) => self.cancel(),
                _ => (),
            }
            if let Some(frame) = self.poll_capture(mode)? {
                session.send(stream, &Message::Frame(frame))?;
                continue;
            }
            if !self.pump(Some(stream.as_fd()), 1000)? {
                continue;
            }
            let held = session.held();
            let msg = session.receive(stream)?;
            let released: Vec<u16> = held
                .into_iter()
                .filter(|c| !session.held().contains(c))
                .collect();
            self.release(&released);
            match msg {
                Message::Close => return Ok(()),
                Message::Key { .. }
                | Message::Pointer { .. }
                | Message::Button { .. }
                | Message::Wheel { .. } => self.input(&msg, mode),
                Message::Focus(_)
                | Message::Visibility(_)
                | Message::Resize(_)
                | Message::Ack(_)
                | Message::Refresh(_) => (),
                _ => bail!("unexpected display control"),
            }
            self.queue.flush()?;
        }
    }
}

/// The xkb keymap for a layout, compiled by xkbcli from libxkbcommon.
pub fn keymap(layout: &str, variant: &str) -> Result<String> {
    let out = Command::new("xkbcli")
        .args(["compile-keymap", "--layout", layout, "--variant", variant])
        .output()
        .context("running xkbcli compile-keymap (libxkbcommon)")?;
    ensure!(
        out.status.success(),
        "xkbcli could not compile layout {layout}"
    );
    Ok(String::from_utf8(out.stdout)?)
}

#[cfg(test)]
mod tests;
