//! Standalone transport probe. No enrollment, disk access or input.
use anyhow::Result;

#[cfg(target_os = "linux")]
mod grid;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod viewer;

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    return linux::run();
    #[cfg(windows)]
    return viewer::run();
    #[cfg(not(any(windows, target_os = "linux")))]
    anyhow::bail!("wada-display needs Windows or Linux")
}
