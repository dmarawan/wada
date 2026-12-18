//! Early boot only. All device setup requires an explicit kernel parameter.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod protocol;

#[cfg(any(target_os = "linux", test))]
fn port(cmdline: &str) -> anyhow::Result<Option<u32>> {
    let mut port = None;
    for arg in cmdline
        .split_ascii_whitespace()
        .take_while(|arg| *arg != "--")
    {
        if let Some(value) = arg.strip_prefix("wada.nbd=") {
            anyhow::ensure!(port.is_none(), "duplicate wada.nbd");
            let n: u32 = value.parse()?;
            anyhow::ensure!((1..u32::MAX).contains(&n), "invalid vsock port");
            port = Some(n);
        }
    }
    Ok(port)
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    if let Some(port) = port(&std::fs::read_to_string("/proc/cmdline")?)? {
        linux::run(port)?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("wada-guest requires a Linux initramfs")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_explicit_unambiguous_port_enables_nbd() {
        assert_eq!(
            port("root=/dev/test xwada.nbd=7 -- wada.nbd=1").unwrap(),
            None
        );
        assert_eq!(port("quiet wada.nbd=12345\n").unwrap(), Some(12345));
        for cmd in [
            "wada.nbd=",
            "wada.nbd=0",
            "wada.nbd=4294967295",
            "wada.nbd=42 wada.nbd=43",
        ] {
            assert!(port(cmd).is_err());
        }
    }
}
