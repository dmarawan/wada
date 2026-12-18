//! A scripted, full-duplex client. Wire values are independent of the server.
use proptest::prelude::*;
use std::io::{self, Read, Write};
use wada_core::nbd::{Backing, Export, Extent, Source};

#[derive(Default)]
struct Wire {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Wire {
    fn send(&mut self, bytes: &[u8]) {
        self.input.get_mut().extend_from_slice(bytes);
    }
    fn option(&mut self, number: u32, body: &[u8]) {
        self.send(b"IHAVEOPT");
        self.send(&number.to_be_bytes());
        self.send(&(body.len() as u32).to_be_bytes());
        self.send(body);
    }
    fn open() -> Self {
        let mut wire = Self::default();
        wire.send(&3u32.to_be_bytes());
        wire.option(1, &[]);
        wire
    }
    fn request(&mut self, op: u32, at: u64, len: u32) {
        self.send(&0x25609513u32.to_be_bytes());
        self.send(&op.to_be_bytes());
        self.send(b"mycookie");
        self.send(&at.to_be_bytes());
        self.send(&len.to_be_bytes());
    }
    fn finish(mut self, disk: &mut Memory) -> Vec<u8> {
        self.request(2, 0, 0);
        fixture().serve(&mut self, disk).unwrap();
        assert_eq!(&self.output[..18], b"NBDMAGICIHAVEOPT\0\x03");
        self.output.split_off(18)
    }
}

#[derive(Default)]
struct Memory {
    bytes: [u8; 16],
    writes: usize,
    flushes: usize,
    fail: bool,
}

impl Backing for Memory {
    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("read fault"));
        }
        let start = offset as usize;
        data.copy_from_slice(&self.bytes[start..start + data.len()]);
        Ok(())
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.writes += 1;
        let start = offset as usize;
        self.bytes[start..start + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

fn disk(offset: u64, writable: bool) -> Source {
    Source::Disk { offset, writable }
}
fn span(start: u64, len: u64, source: Source) -> Extent {
    Extent { start, len, source }
}
fn fixture() -> Export {
    Export::new(
        16,
        vec![
            span(0, 4, Source::Private(b"GPT!".to_vec())),
            span(4, 4, disk(8, true)),
            span(8, 4, Source::Zero),
            span(12, 4, disk(2, false)),
        ],
    )
    .unwrap()
}

#[test]
fn rejects_gaps_overlaps_overflows_aliases_and_bad_buffers() {
    assert!(Export::new(0, vec![]).is_err());
    for plan in [
        vec![span(0, 7, Source::Zero)],
        vec![span(0, 0, Source::Zero), span(0, 8, Source::Zero)],
        vec![span(0, 4, Source::Zero), span(5, 3, Source::Zero)],
        vec![span(0, 4, Source::Zero), span(3, 5, Source::Zero)],
        vec![span(0, 4, Source::Zero), span(4, u64::MAX, Source::Zero)],
        vec![span(0, 8, disk(u64::MAX, true))],
        vec![span(0, 4, disk(1, true)), span(4, 4, disk(4, false))],
        vec![span(0, 8, Source::Private(vec![0; 7]))],
    ] {
        assert!(Export::new(8, plan).is_err());
    }
}

const EXPORT: &[u8] = b"\0\0\0\0\0\0\0\x10\0\x05";

fn option_reply(expected: &mut Vec<u8>, option: u32, kind: u32, payload: &[u8]) {
    expected.extend(0x3e889045565a9u64.to_be_bytes());
    expected.extend(option.to_be_bytes());
    expected.extend(kind.to_be_bytes());
    expected.extend((payload.len() as u32).to_be_bytes());
    expected.extend(payload);
}

#[test]
fn option_errors_then_go_with_block_sizes() {
    let mut wire = Wire::default();
    wire.send(&3u32.to_be_bytes());
    wire.option(42, b"skip this");
    wire.option(7, &[0; 5]);
    wire.option(7, &[0, 0, 0, 0, 0, 1]);
    wire.option(7, b"\0\0\0\x01x\0\0");
    wire.option(7, &[0, 0, 0, 0, 0, 2, 0, 0, 0, 3]);
    let mut expected = Vec::new();
    option_reply(&mut expected, 42, 0x80000001, &[]);
    option_reply(&mut expected, 7, 0x80000003, &[]);
    option_reply(&mut expected, 7, 0x80000003, &[]);
    option_reply(&mut expected, 7, 0x80000006, &[]);
    option_reply(&mut expected, 7, 3, &[&[0, 0], EXPORT].concat());
    option_reply(
        &mut expected,
        7,
        3,
        &[0, 3, 0, 0, 0, 1, 0, 0, 16, 0, 2, 0, 0, 0],
    );
    option_reply(&mut expected, 7, 1, &[]);
    assert_eq!(wire.finish(&mut Memory::default()), expected);
}

#[test]
fn nonempty_export_name_ends_negotiation_without_an_option_reply() {
    let mut wire = Wire::default();
    wire.send(&3u32.to_be_bytes());
    wire.option(1, b"unknown");
    wire.option(1, &[]);
    let error = fixture()
        .serve(&mut wire, &mut Memory::default())
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(wire.output, b"NBDMAGICIHAVEOPT\0\x03");
}

#[test]
fn bad_request_magic_ends_the_session_without_reply_or_payload_drain() {
    let mut wire = Wire::open();
    let start = wire.input.get_ref().len();
    wire.request(1, 4, 4);
    wire.input.get_mut()[start] ^= 1;
    let payload = wire.input.get_ref().len();
    wire.send(b"data");
    let mut disk = Memory::default();
    let error = fixture().serve(&mut wire, &mut disk).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(wire.input.position(), payload as u64);
    assert_eq!(&wire.output[18..], EXPORT);
    assert_eq!(disk.writes, 0);
}

#[test]
fn disconnect_ignores_offset_and_length_without_a_reply() {
    let mut wire = Wire::open();
    wire.request(2, u64::MAX, u32::MAX);
    fixture().serve(&mut wire, &mut Memory::default()).unwrap();
    assert_eq!(&wire.output[18..], EXPORT);
}

#[test]
fn legacy_export_padding_is_negotiated() {
    let mut wire = Wire::default();
    wire.send(&1u32.to_be_bytes());
    wire.option(1, &[]);
    assert_eq!(
        wire.finish(&mut Memory::default()),
        [EXPORT, &[0; 124]].concat()
    );
}

fn reply(expected: &mut Vec<u8>, errno: u32, body: &[u8]) {
    expected.extend(0x67446698u32.to_be_bytes());
    expected.extend(errno.to_be_bytes());
    expected.extend(b"mycookie");
    expected.extend(body);
}

#[test]
fn mixed_write_is_preflighted_and_rejections_preserve_framing() {
    let mut disk = Memory {
        bytes: *b"01READ6789abcdef",
        ..Default::default()
    };
    let mut wire = Wire::open();
    let mut expected = EXPORT.to_vec();
    for (offset, body) in [(2, &b"partial"[..]), (8, b"zero"), (12, b"ro")] {
        wire.request(1, offset, body.len() as u32);
        wire.send(body);
        reply(&mut expected, 1, &[]);
    }
    wire.request(0, 0, 16);
    reply(&mut expected, 0, b"GPT!89ab\0\0\0\0READ");
    wire.request(1, 3, 4);
    wire.send(b"?123");
    reply(&mut expected, 0, &[]);
    wire.request(3, 0, 0);
    reply(&mut expected, 0, &[]);
    wire.request(0, 1, 6);
    reply(&mut expected, 0, b"PT?123");
    assert_eq!(wire.finish(&mut disk), expected);
    assert_eq!(disk.bytes, *b"01READ67123bcdef");
    assert_eq!((disk.writes, disk.flushes), (1, 1));
}

#[test]
fn bad_commands_flags_ranges_and_backend_errors_keep_the_connection() {
    let mut wire = Wire::open();
    let mut expected = EXPORT.to_vec();
    for (cmd, offset, len) in [
        (4, 0, 4),
        (6, 0, 4),
        (0xffff, 0, 1),
        (0, u64::MAX, 2),
        (0, 0, 0),
        (0, 1, 32 * 1024 * 1024 + 1),
        (3, 1, 0),
        (0x10001, 4, 4),
    ] {
        wire.request(cmd, offset, len);
        reply(&mut expected, 22, &[]);
    }
    wire.send(b"skip");
    wire.request(0, 0, 8);
    reply(&mut expected, 5, &[]);
    wire.request(0, 0, 4);
    reply(&mut expected, 0, b"GPT!");
    assert_eq!(
        wire.finish(&mut Memory {
            fail: true,
            ..Default::default()
        }),
        expected
    );
}

#[test]
fn truncated_write_never_reaches_backend() {
    let mut wire = Wire::open();
    wire.request(1, 4, 4);
    wire.send(b"abc");
    let mut disk = Memory::default();
    assert_eq!(
        fixture().serve(&mut wire, &mut disk).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(disk.writes, 0);
}

#[test]
fn oversized_request_within_the_export_is_refused() {
    let size = (32 << 20) + 1;
    let mut export = Export::new(size, vec![span(0, size, Source::Zero)]).unwrap();
    let mut wire = Wire::open();
    wire.request(0, 0, size as u32);
    wire.request(2, 0, 0);
    export.serve(&mut wire, &mut Memory::default()).unwrap();
    let mut expected = EXPORT.to_vec();
    // The size is encoded separately from the transfer limit.
    expected[..8].copy_from_slice(&size.to_be_bytes());
    reply(&mut expected, 22, &[]);
    assert_eq!(&wire.output[18..], expected);
}

proptest! {
    #[test]
    fn denied_ranges_are_side_effect_free(at in prop_oneof![0..18u64,Just(u64::MAX)],len in 1..20u32) {
        prop_assume!(at.saturating_add(u64::from(len))>8);
        let mut wire=Wire::open();
        wire.request(1,at,len);
        wire.send(&vec![0xff;len as usize]);
        wire.request(0,0,16);
        let mut expected=EXPORT.to_vec();
        reply(&mut expected,1,&[]);
        reply(&mut expected,0,b"GPT!\0\0\0\0\0\0\0\0\0\0\0\0");
        let mut disk=Memory::default();
        prop_assert_eq!(wire.finish(&mut disk),expected);
        prop_assert_eq!(disk.writes,0);
    }

    #[test]
    fn malformed_handshake(flags in prop_oneof![Just(3u32),any::<u32>()],
        option in prop_oneof![Just(7u32),Just(1u32),any::<u32>()],
        len in any::<Option<u32>>(),bytes in prop::collection::vec(any::<u8>(),0..256)) {
        let mut wire=Wire::default();
        wire.send(&flags.to_be_bytes());
        wire.send(b"IHAVEOPT");
        wire.send(&option.to_be_bytes());
        wire.send(&len.unwrap_or(bytes.len() as u32).to_be_bytes());
        wire.send(&bytes);
        let _ = fixture().serve(&mut wire,&mut Memory::default());
    }

    #[test]
    fn malformed_requests(op in prop_oneof![0..8u32,any::<u32>()],
        at in prop_oneof![0..20u64,any::<u64>()],
        len in prop_oneof![0..20u32,any::<u32>()], bytes in prop::collection::vec(any::<u8>(),0..64)) {
        let mut wire=Wire::open();
        wire.request(op,at,len);
        wire.send(&bytes);
        let mut disk=Memory::default();
        let _ = fixture().serve(&mut wire,&mut disk);
        prop_assert_eq!(&disk.bytes[..8],&[0;8]);
        prop_assert_eq!(&disk.bytes[12..],&[0;4]);
    }
}
