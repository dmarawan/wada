//! Standalone display probe. No enrollment, disk access or Hyprland.
use anyhow::Result;

mod timing;

const PHASE: u64 = 120;

fn report(
    mode: wada_core::display::Mode,
    sequence: u64,
    bytes: &mut usize,
    start: &mut std::time::Instant,
) {
    if sequence == PHASE || sequence == 2 * PHASE {
        let secs = start.elapsed().as_secs_f64();
        let kind = if sequence == PHASE { "full" } else { "damage" };
        println!(
            "{}x{} {kind}: {PHASE} frames, {bytes} pixel bytes in {secs:.3}s, {:.2} MB/s, {:.1} fps",
            mode.width,
            mode.height,
            *bytes as f64 / secs / 1e6,
            PHASE as f64 / secs
        );
        *start = std::time::Instant::now();
        *bytes = 0;
    }
}

#[cfg(target_os = "linux")]
mod gpu;
#[cfg(target_os = "linux")]
mod grid;
#[cfg(any(windows, test))]
mod keymap;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(windows, test))]
mod resize;
#[cfg(windows)]
mod viewer;
#[cfg(target_os = "linux")]
mod wayland;

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    return linux::run();
    #[cfg(windows)]
    return viewer::run();
    #[cfg(not(any(windows, target_os = "linux")))]
    anyhow::bail!("wada-display needs Windows or Linux")
}
