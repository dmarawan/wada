//! Only the UI thread installs and services the low-level hook. The
//! worker can withdraw permission immediately, even during a disconnect.
use super::*;
use std::cell::Cell;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, GetFocus, VK_CONTROL};

pub(super) static INTERACTIVE: AtomicBool = AtomicBool::new(false);
thread_local! {
    static HOOK: Cell<Option<(HWND, HHOOK)>> = const { Cell::new(None) };
    static HELD: Cell<u8> = const { Cell::new(0) };
}

fn eligible(hwnd: HWND) -> bool {
    // SAFETY: Queried from the thread owning the window. Foreground
    // alone isn't enough when another control has keyboard focus.
    unsafe {
        INTERACTIVE.load(Ordering::Acquire)
            && GetForegroundWindow() == hwnd
            && GetFocus() == hwnd
            && !IsIconic(hwnd).as_bool()
    }
}

pub(super) fn release() {
    if let Some((_, hook)) = HOOK.take() {
        // SAFETY: We own the handle and disable forwarding before removal.
        unsafe {
            let _ = UnhookWindowsHookEx(hook);
        }
    }
    HELD.set(0);
}

pub(super) struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        release();
    }
}

pub(super) fn sync(hwnd: HWND) -> Result<()> {
    if !eligible(hwnd) {
        release();
    } else if HOOK.get().is_none() {
        // SAFETY: The callback is in this executable, and its thread
        // pumps messages until the guard removes the hook.
        let hook = unsafe {
            SetWindowsHookExW(
                WH_KEYBOARD_LL,
                Some(keyboard),
                Some(GetModuleHandleW(None)?.into()),
                0,
            )?
        };
        HOOK.set(Some((hwnd, hook)));
    }
    Ok(())
}

unsafe extern "system" fn keyboard(n: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: Only HC_ACTION supplies a keyboard structure. Recheck
    // focus before looking at it, including while WM_KILLFOCUS is queued.
    unsafe {
        if n == HC_ACTION as i32 && HOOK.get().is_some_and(|(hwnd, _)| eligible(hwnd)) {
            let k = &*(l.0 as *const KBDLLHOOKSTRUCT);
            if !k.flags.contains(LLKHF_INJECTED) {
                let mut held = HELD.get();
                let pressed = !k.flags.contains(LLKHF_UP);
                let ctrl = k.vkCode == 0x1b && GetAsyncKeyState(VK_CONTROL.0.into()) < 0;
                if let Some(code) = crate::keymap::shortcut(
                    &mut held,
                    k.vkCode,
                    pressed,
                    k.flags.contains(LLKHF_ALTDOWN),
                    ctrl,
                ) {
                    HELD.set(held);
                    post(Event::Key { code, pressed });
                    return LRESULT(1);
                }
            }
        }
        CallNextHookEx(None, n, w, l)
    }
}
