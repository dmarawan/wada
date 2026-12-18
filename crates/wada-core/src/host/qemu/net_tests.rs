//! T46: what a guest on Wada's passt can reach. A minimal guest speaks
//! Ethernet frames over the same kind of connected socket QEMU uses (each
//! frame after a 4-byte big-endian length) to passt started with
//! `passt_args`. CI runs this under the service unit's own sandbox settings,
//! as the VM account.

use std::io::{ErrorKind, Read};
use std::net::{Ipv4Addr, TcpListener};
use std::time::Instant;

use super::*;
use anyhow::{Context, Result, bail, ensure};

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const WAIT: Duration = Duration::from_secs(10);

struct Guest {
    passt: ChildGuard,
    link: UnixStream,
    mac: [u8; 6],
    addr: [u8; 4],
}

struct Lease {
    addr: [u8; 4],
    router: Option<[u8; 4]>,
    dns: Vec<[u8; 4]>,
    server_mac: [u8; 6],
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0)))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, segment: &[u8]) -> Vec<u8> {
    let total = (20 + segment.len()) as u16;
    let mut packet = vec![0x45, 0];
    packet.extend(total.to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, proto, 0, 0]);
    packet.extend(src);
    packet.extend(dst);
    let sum = checksum(&packet);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend(segment);
    packet
}

fn transport(src: [u8; 4], dst: [u8; 4], proto: u8, mut segment: Vec<u8>, at: usize) -> Vec<u8> {
    let mut pseudo = Vec::from(src);
    pseudo.extend(dst);
    pseudo.extend([0, proto]);
    pseudo.extend((segment.len() as u16).to_be_bytes());
    pseudo.extend(&segment);
    let sum = match checksum(&pseudo) {
        0 => 0xffff,
        sum => sum,
    };
    segment[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    ipv4(src, dst, proto, &segment)
}

fn udp(src: [u8; 4], dst: [u8; 4], ports: (u16, u16), data: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(ports.0.to_be_bytes());
    segment.extend(ports.1.to_be_bytes());
    segment.extend(((8 + data.len()) as u16).to_be_bytes());
    segment.extend([0, 0]);
    segment.extend(data);
    transport(src, dst, 17, segment, 6)
}

fn syn(src: [u8; 4], dst: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend(ports.0.to_be_bytes());
    segment.extend(ports.1.to_be_bytes());
    segment.extend(1u32.to_be_bytes());
    segment.extend(0u32.to_be_bytes());
    segment.extend([5 << 4, 0x02]);
    segment.extend(64240u16.to_be_bytes());
    segment.extend([0, 0, 0, 0]);
    transport(src, dst, 6, segment, 16)
}

/// A received IPv4 packet: (protocol, source, source port, destination port,
/// transport segment).
type Packet<'a> = (u8, [u8; 4], u16, u16, &'a [u8]);

fn parse(frame: &[u8]) -> Option<Packet<'_>> {
    if frame.len() < 34 || frame[12..14] != [0x08, 0x00] {
        return None;
    }
    let ip = &frame[14..];
    let header = usize::from(ip[0] & 0xf) * 4;
    let segment = ip.get(header..)?;
    if segment.len() < 8 {
        return None;
    }
    let port = |at: usize| u16::from_be_bytes([segment[at], segment[at + 1]]);
    Some((
        ip[9],
        ip[12..16].try_into().ok()?,
        port(0),
        port(2),
        segment,
    ))
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut query = vec![0x57, 0x41, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    query
}

fn skip_name(data: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *data.get(at)?;
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        at += 1 + usize::from(len);
        if len == 0 {
            return Some(at);
        }
    }
}

/// The first A record of a reply to `dns_query`.
fn dns_answer(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() < 12 || data[..2] != [0x57, 0x41] || data[2] & 0x80 == 0 || data[3] & 0xf != 0 {
        return None;
    }
    let answers = u16::from_be_bytes([data[6], data[7]]);
    let mut at = skip_name(data, 12)? + 4;
    for _ in 0..answers {
        at = skip_name(data, at)?;
        let kind = u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]);
        let len = usize::from(u16::from_be_bytes([*data.get(at + 8)?, *data.get(at + 9)?]));
        at += 10;
        if kind == 1 && len == 4 {
            return data.get(at..at + 4)?.try_into().ok();
        }
        at += len;
    }
    None
}

impl Guest {
    fn start(args: Vec<String>) -> Result<(Self, Lease)> {
        let (link, passt_side) = UnixStream::pair()?;
        let fd = passt_side.as_raw_fd();
        let mut command = Command::new(PASST);
        let args = args
            .into_iter()
            .map(|a| if a == "PASST_FD" { fd.to_string() } else { a });
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let passt = ChildGuard::spawn(command, &File::open("/")?, &[fd])?;
        drop(passt_side);
        link.set_read_timeout(Some(Duration::from_millis(200)))?;
        let mut guest = Guest {
            passt,
            link,
            mac: [0xff; 6],
            addr: [0; 4],
        };
        let lease = guest.dhcp()?;
        guest.mac = lease.server_mac;
        guest.addr = lease.addr;
        Ok((guest, lease))
    }

    fn send(&mut self, packet: &[u8]) -> Result<()> {
        let mut frame = Vec::from(self.mac);
        frame.extend(GUEST_MAC);
        frame.extend([0x08, 0x00]);
        frame.extend(packet);
        let mut message = (frame.len() as u32).to_be_bytes().to_vec();
        message.extend(frame);
        self.link.write_all(&message)?;
        Ok(())
    }

    /// The next frame, or None once `deadline` passes.
    fn receive(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>> {
        let mut len = [0; 4];
        loop {
            if Instant::now() > deadline {
                return Ok(None);
            }
            match self.link.read_exact(&mut len) {
                Ok(()) => break,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if let Some(status) = self.passt.0.try_wait()? {
                        bail!("passt exited with {status}");
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        let mut frame = vec![0; u32::from_be_bytes(len) as usize];
        self.link.set_read_timeout(Some(WAIT))?;
        let read = self.link.read_exact(&mut frame);
        self.link
            .set_read_timeout(Some(Duration::from_millis(200)))?;
        read?;
        Ok(Some(frame))
    }

    fn dhcp(&mut self) -> Result<Lease> {
        let mut bootp = vec![1, 1, 6, 0, 0x57, 0x41, 0x44, 0x41, 0, 0, 0x80, 0];
        bootp.extend([0; 16]);
        bootp.extend(GUEST_MAC);
        bootp.extend([0; 10 + 64 + 128]);
        bootp.extend([0x63, 0x82, 0x53, 0x63, 53, 1, 1, 55, 3, 1, 3, 6, 255]);
        self.send(&udp([0; 4], [255; 4], (68, 67), &bootp))?;
        let deadline = Instant::now() + WAIT;
        while let Some(frame) = self.receive(deadline)? {
            let Some((17, _, 67, 68, segment)) = parse(&frame) else {
                continue;
            };
            let data = &segment[8..];
            if data.len() < 240 || data[4..8] != [0x57, 0x41, 0x44, 0x41] {
                continue;
            }
            let mut lease = Lease {
                addr: data[16..20].try_into()?,
                router: None,
                dns: Vec::new(),
                server_mac: frame[6..12].try_into()?,
            };
            let mut at = 240;
            while let (Some(&code), Some(&len)) = (data.get(at), data.get(at + 1)) {
                let value = data
                    .get(at + 2..at + 2 + usize::from(len))
                    .context("DHCP")?;
                match code {
                    255 => break,
                    3 => lease.router = value.get(..4).map(|v| v.try_into()).transpose()?,
                    6 => lease.dns.extend_from_slice(value.as_chunks::<4>().0),
                    _ => {}
                }
                at += 2 + usize::from(len);
            }
            return Ok(lease);
        }
        bail!("no DHCP offer from passt")
    }

    fn resolve(&mut self, server: [u8; 4], name: &str) -> Result<[u8; 4]> {
        self.send(&udp(self.addr, server, (40000, 53), &dns_query(name)))?;
        let deadline = Instant::now() + WAIT;
        while let Some(frame) = self.receive(deadline)? {
            if let Some((17, from, 53, 40000, segment)) = parse(&frame)
                && from == server
                && let Some(addr) = dns_answer(&segment[8..])
            {
                return Ok(addr);
            }
        }
        bail!("no DNS answer from {}", Ipv4Addr::from(server))
    }

    /// Whether `to` answers a SYN with SYN-ACK.
    fn connects(&mut self, to: [u8; 4], port: u16, from_port: u16) -> Result<bool> {
        self.send(&syn(self.addr, to, (from_port, port)))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        while let Some(frame) = self.receive(deadline)? {
            if let Some((6, from, p, q, segment)) = parse(&frame)
                && (from, p, q) == (to, port, from_port)
                && segment.len() >= 14
            {
                return Ok(segment[13] & 0x12 == 0x12);
            }
        }
        Ok(false)
    }
}

/// Returns whether the guest reached a service that listens only on the
/// host's loopback, after checking DHCP, DNS and the internet.
fn probe(args: Vec<String>) -> Result<bool> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let (mut guest, lease) = Guest::start(args)?;
    eprintln!(
        "lease {} router {:?} dns {:?}",
        Ipv4Addr::from(lease.addr),
        lease.router.map(Ipv4Addr::from),
        lease
            .dns
            .iter()
            .map(|d| Ipv4Addr::from(*d))
            .collect::<Vec<_>>()
    );
    let server = *lease.dns.first().context("passt offered no DNS server")?;
    let addr = guest.resolve(server, "example.com")?;
    eprintln!("example.com is {}", Ipv4Addr::from(addr));
    ensure!(
        guest.connects(addr, 80, 40001)?,
        "no TCP connection to the internet"
    );
    let mut targets = vec![DNS_FORWARD.parse::<Ipv4Addr>()?.octets()];
    targets.extend(lease.router);
    for (i, to) in targets.into_iter().enumerate() {
        let answered = guest.connects(to, port, 40002 + i as u16)?;
        eprintln!("{} port {port} answered: {answered}", Ipv4Addr::from(to));
    }
    std::thread::sleep(Duration::from_millis(500));
    Ok(match listener.accept() {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::WouldBlock => false,
        Err(e) => return Err(e.into()),
    })
}

#[test]
#[ignore = "requires passt and internet access; CI runs it under the service unit's sandbox"]
fn guest_network() -> Result<()> {
    let args = passt_args(-1)
        .into_iter()
        .map(|a| if a == "-1" { "PASST_FD".into() } else { a })
        .collect::<Vec<_>>();
    ensure!(
        !probe(args.clone())?,
        "the guest reached a service listening only on the host's loopback"
    );
    // Control: the same probe must see the service once passt maps the
    // gateway to the host, or the check above proves nothing.
    let mapped = args.into_iter().filter(|a| a != "--no-map-gw").collect();
    ensure!(
        probe(mapped)?,
        "control failed: the gateway mapping did not reach the host"
    );
    eprintln!("Wada's passt reaches DNS and the internet, not the host's loopback services");
    Ok(())
}
