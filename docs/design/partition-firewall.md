# Partition firewall

## Decisions at a glance

**T6 · Design in review.** Start with a prepared Windows guest on a Linux host.
The primary danger is two systems using the same partition, often because of a
desktop automount, a hibernated OS, a stale device or a race during startup.

**Hard guarantee — the guest can never address host bytes.** Even a guest that
ignores GPT and issues arbitrary block requests can reach only its own confirmed
partitions and private files. The Linux device-mapper (dm) table enforces this.
No target maps a host partition, real ESP, physical GPT or whole-disk handle.

```text
Windows → virtio-blk → unprivileged QEMU → one claimed dm device
                                            ├─ linear → guest partitions only
                                            ├─ linear → two read-only GPT loops
                                            ├─ linear → private writable ESP loop
                                            └─ error  → all remaining space
```

| Decision for v1 | Why it matters |
|---|---|
| Preserve disk size, guest offsets, GUIDs and slot numbers | Avoid breaking boot references. Replace the real ESP with T7's private one. |
| Pass the assembled disk directly to QEMU | Keep a userspace server and per-write sync out of normal I/O. Propagate guest durability requests. |
| Reject hole reads and writes | Never report a lost write as successful. Qualify guests against probe errors. |
| Claim devices, suppress automount and recheck use | Prevent ordinary double mounts and catch stale plans before the first guest write. |
| Keep a recovery record through final flush and release | Treat crashes and abandoned devices as unclean sessions. |

**Limit of the guarantee.** Mapping protects the host from the guest. It cannot
prevent a host administrator or another storage manager opening the guest's bytes.
v1 trusts the host kernel, supervisor, QEMU and cooperating host services. It targets
stock Arch, Fedora and Ubuntu without requiring SELinux. Unresolved ownership or a
reproducible double mount on a supported setup blocks release. A hostile host root,
hypervisor escape or dishonest storage firmware is outside the model.

**Review focus.** Verify [the exact map](#worked-table), [exclusive use](#acquire-verify-run)
and [durability](#persistence-contract-with-t8) on disposable images. The
[hardened profile](#hardened-profile) adds protection against competing host tools
and more precise guest I/O behavior. [Windows hosts](#windows-host-phase-2) need
separate proof of exclusion, particularly when Windows exposes no volume to lock.

## V1 requirements

1. **Confirm ownership.** Identify one installation and its complete boot set. Bind
   consent to device identities, both GPTs and exact writable ranges. Refuse to
   guess from filesystem signatures or reuse consent after a change.
2. **Reject unsafe handoffs.** Check the running OS, mounts in all namespaces,
   swap, holders, hibernation, NTFS state and interrupted sessions. Refuse busy or
   unknown inputs. Never mount, repair, resize or evict the other OS.
3. **Construct a closed map.** Generate both GPTs, preserve geometry and give OVMF
   a private ESP. Verify every dm target against the plan. Never put the parent
   device in a target, even with an offset. No raw fallback or live table reload.
4. **Claim before launch.** Suppress discovery before attachment, let dm claim its
   inputs, exclusively open the output and hand QEMU that exact descriptor. Repeat
   admission with vCPUs stopped. Abort on drift.
5. **Keep data I/O asynchronous.** Use direct virtio-blk with `cache=none` and
   `aio=native` or a qualified `io_uring` backend. Honor FLUSH and FUA semantics.
   Disable discard, passthrough, snapshots and hotplug.
6. **Supervise the session.** Revalidate on events and periodically. Stop on lost
   exclusivity, geometry changes or durability failure. Hold claims until QEMU
   exits and the final flush completes. Reconcile crashes before another launch.
7. **Qualify each supported stack.** Pass the [image oracle](#how-to-prove-isolation-without-real-disks),
   race, crash and boot tests, and publish [performance results](#performance-budget-and-benchmark).
   Human review precedes any disk-writing change under the [safety rules](../../AGENTS.md#safety-rules).

## Hardened profile

These later additions address risks beyond v1's cooperating host and supported
guest configurations. Neither is needed to remove host extents from the map.

- **Optional host access controls.** Where available, use a reviewed SELinux or equivalent
  policy to restrict raw opens, alternate nodes, dm control and loop setup to trusted
  domains, including container access. This narrows the race with nonexclusive raw
  users and competing dm managers. It cannot revoke all existing descriptors or
  constrain a hostile administrator.
- **Optional request filter.** For guests that probe holes or need a write rejected
  before any part reaches dm, put an unprivileged [NBD][nbd] worker on the same
  claimed output. It can synthesize zeros, protect metadata independently and
  preflight writes. Keep the kernel map underneath it. Require the same flush tests
  and measure the cost before enabling it. See [the comparison](#why-direct-dm-for-v1).

## What the boundary protects

The [project design](../DESIGN.md#partition-firewall) gives the VM a synthetic disk.
Let `G` be the confirmed, disjoint byte ranges owned solely by this guest. For every
guest request, the only **raw source disk** bytes it may read or change are in `G`,
at the same offset. This includes the first and last byte of each range. The GPT,
ESP and VM state live in separate host-managed files. Those files consume host
filesystem space but give the VM no way to address its blocks. The guest can destroy
its own data. There is no rollback of ordinary guest writes. State this before
asking for confirmation.

The GPT describes the view. **The mapping enforces it.** A forged partition entry
or a request to the entire virtual disk cannot select a host extent. Check all
intervals before activation and keep the table fixed. Never attach a host storage
controller, physical disk, host firmware variables or shared block device. Expose
no guest-controlled management or ioctl channel. Even a single-target linear
mapping can forward some ioctls [under certain conditions][linear-code].

### Admission and ownership

Start with one fixed, basic GPT disk and one prepared Windows installation on Linux.
Require a recorded selection bound to the disk identity, both table digests and the
specific guest partition GUIDs, byte ranges and purposes. Confirm it with the user at
each launch. An NTFS signature, a Microsoft type GUID or a `doctor` suggestion alone
does not establish ownership.

Allow the verified Windows system volume and, if independently attributed, its dedicated
MSR and recovery partitions. Require the complete approved boot set. Omit unrelated
data, shared volumes, host boot/root/swap, other installations and all physical ESPs.
Reject ambiguous dependencies, extended/mixed or hybrid layouts, dynamic disks, RAID,
multipath, spanning volumes, overlapping kernel partitions and unsupported storage stacks.
Never infer ownership from adjacency. Require one unambiguous installation, verified
against native preparation records and its BCD. T18 tracks cases where today's scanner
groups multiple Windows installations together. The example assumes a dedicated MSR.

Require successful read-only checks and a clean system volume. In particular, T2's
[`WindowsState`](../../crates/wada-core/src/ntfs.rs) must be `Clean { system_volume: true }`
for the selected OS. Block hibernation, Fast Startup state, dirty or unknown NTFS
(including `wake`) and opaque BitLocker until safety can be proved. Some are warnings in
`doctor`. A diagnostic verdict alone is insufficient. Require T9 to disable hibernation
and Fast Startup with a logged, reversible change. Reject saved VM state and host
hibernation across a session. Never mount, repair or resize another OS's filesystem.

## Geometry and identity

Use half-open byte intervals internally. Let `D` be disk bytes, `L` logical bytes per
sector (512 or 4096), `P` physical bytes per sector and `N = D / L`. Require exact
division, checked arithmetic through the final system call, zero alignment offset, and
boundaries aligned to both `L` and `P`. Support 512n, 512e and 4Kn only after testing each.
Enforce device alignment constraints and reject a partition sharing a physical sector
with anything outside its range. Never round a real extent up or down.

Packing saves no backing storage for a hole and changes offsets. Keep the disk GUID,
each retained partition's unique GUID, type, attributes, name, slot, start and length.
The underlying filesystem bytes, serial numbers and encryption headers stay in place.

- **Windows.** Distinguish a BCD object's GUID from the device it names. Check the boot
  manager's ESP, the loader's `device` and its `osdevice` (system root) separately.
  [Microsoft's BCD examples][bcd] and [BCDEdit reference][bcd-set] describe the entries.
  The [qualified partition schema][wmi] has partition style, disk signature and partition
  identifier. The [phnt layout][phnt] shows two GUIDs for GPT and a disk signature plus
  byte offset for MBR. That last source is independent documentation. The Microsoft
  references leave build-specific boot behavior open. Preserve both GPT IDs for the
  OS. Retaining offsets is conservative.
  Reject BIOS/MBR. A copied BCD can still refer to the old ESP or another installation.
  T7 must validate or rebuild those references in its private copy.
- **Linux, phase 2.** Keeping the data preserves filesystem UUIDs and LUKS UUIDs.
  Keeping the unique GPT GUID preserves `PARTUUID`. Check [fstab][fstab],
  [crypttab][crypttab], the initramfs and kernel command line together.
  [Kernel lookup][root] supports `root=PARTUUID=…`. Filesystem UUID resolution and
  unlocking may need the initramfs. Require all dependencies, including separate
  `/boot`, keys and root mapper, to resolve inside the view. Reject pending resume,
  unstable device names and missing dependencies. T10 must handle native ESP references,
  resume/swap and host mounts reversibly without breaking native boot. Never expose
  another partition just to satisfy a stale reference.

[UEFI chapter 5][gpt] requires new GUIDs for copies and warns of indeterminate results
for duplicates. This is one live installation projected into a separate machine. Never
treat it as an independently attachable clone. Give the **new** ESP its own stable,
random partition GUID and FAT ID per VM. Reject zero, duplicate or ambiguous identities
across the scanned source disks, private assets and VM attachments. The deliberate
source/view identity match must stay isolated. Prevent host discovery of the synthetic
table and any duplicate UUID links before creating devices. If this cannot be enforced,
block launch. Never randomize a real ID to fix a collision.

### Generated GPT

Reserve the first and last MiB for private metadata, including zero padding. Set
`M = 1 MiB / L`, `A = 16384 / L`. Use 128 entries of 128 bytes, usable LBAs
`M … N-M-1` inclusive. Reject undersized disks, retained slots above 128 or any visible
partition that would intersect the reservations. This deliberately excludes some
end-of-disk layouts. It costs two MiB of private storage and keeps dm boundaries aligned
even on 512e.

| Logical blocks, inclusive | Generated content |
|---|---|
| 0 | Protective MBR, one type `0xEE` entry from 1 for `min(N-1, 0xffffffff)` blocks, signature `55 aa`, zero boot code, disk signature and reserved bytes |
| 1 | Primary GPT header, alternate `N-1`, array at 2 |
| 2 … `1+A` | Primary entry array |
| `N-1-A` … `N-2` | Identical backup array |
| `N-1` | Backup header, alternate 1, array at `N-1-A` |

Use the [UEFI protective record and GPT encoding][gpt], including CHS fields,
little-endian fields, GUID byte order and each header's own LBA. Zero every unused slot
and all padding. Populate only retained slots and T7's ESP. Give the ESP type
`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`. Compute CRC32 over exactly
the array bytes, then each header over its declared size with its CRC field cleared.
Reparse both copies independently. Generate fresh private files every session. Never
copy physical boot code, hidden names, stale slots or disk slack.

### T7 and firmware contract

T7 receives a validated layout, the one selected ESP slot and bounds, `L`, the new ESP
identity, architecture and approved loader/OS identities. Place a private file over
**exactly** the virtual interval of the original ESP. Its physical counterpart may
remain mounted by the host. Take a consistent, read-only copy of approved guest boot
files from an authorized source, verifying the source generation before and after.
No new mount, raw forwarding or write to the source. Abort on a changing or ambiguous
source. Do not import host loaders, keys or unrelated BCD entries.

T7 returns a fixed-length raw FAT32 **volume** (no nested partition table), matching
sector size and valid FAT geometry, plus a manifest of length, GUIDs, FAT ID, loader
path, boot files, hashes and source generation. Verify the [EFI filesystem rules][fat],
free space for updates, and that the BCD resolves inside this disk. A small 512-byte
ESP may be unsuitable for FAT32 on 4Kn. Reject insufficient space. Do not move or
enlarge a real partition.

T8 uses read-only OVMF code and a per-VM writable variable store. Seed an active
`Boot####` in `BootOrder` with a short-form HD node (slot, start LBA, length, GPT
unique **private ESP** GUID) and file path `\EFI\Microsoft\Boot\bootmgfw.efi`.
[UEFI chapter 3][boot] matches the GUID and partition number. Test fresh variables
and subsequent boots. A validated `\EFI\BOOT\BOOTX64.EFI` can be a recovery path
on x86-64. Do not rely on fixed-disk fallback or change host NVRAM.

Persist guest ESP updates and variables privately across clean boots. Store a baseline
and generation log. Treat guest-written FAT, BCD and variables as untrusted. Validate in
a sandbox before reuse. If native or VM servicing diverges, quarantine the generation
until checked. Never blindly refresh it or copy back to the real ESP. Restoring an old
ESP alone does not undo an OS update.

## Linux data path

### Worked table

Example with a 32 GiB disk. Intervals below are in MiB. The source has ESP #1
`[1,513)`, MSR #2 `[513,529)`, Windows #3 `[529,16913)` and host Linux #4
`[16913,32767)`. The view has private #1, real #2 and #3, and an empty fourth slot.
Assume the verified partition nodes are `259:2` and `259:3`. Assume loops `7:40`,
`7:41` and `7:42` hold the primary MiB, 512 MiB ESP and final MiB respectively.
These numbers are illustrative and must never be reused as discovery inputs.

[dm table syntax][dmsetup] uses **512-byte sectors** for start, length and
[linear target offset][linear]. The following is the complete table for those identities.

```text
0        2048     linear 7:40  0
2048     1048576  linear 7:41  0
1050624  32768    linear 259:2 0
1083392  33554432 linear 259:3 0
34637824 32468992 error
67106816 2048     linear 7:42  0
```

Rows abut and end at 67,108,864 sectors. Each real target begins at **partition-relative
zero**. Adding the original disk offset again would be wrong. No whole-disk device
appears in the table. The last loop contains the backup at the end of the file. Each
other hidden interval, including unallocated space, gets an explicit `error` row.

For GPT interval `[first,last]`, dm start is `first × (L/512)` and length is
`(last-first+1) × (L/512)`. For the same byte layout the dm numbers above are unchanged.

| Geometry | GPT block count | Primary array | Windows LBAs, inclusive | Backup header |
|---|---:|---|---|---:|
| 512n or 512e | 67,108,864 | 2–33 | 1,083,392–34,637,823 | 67,108,863 |
| 4Kn | 8,388,608 | 2–5 | 135,424–4,329,727 | 8,388,607 |

Configure each [loop][loop] from a pinned, preallocated, nonsparse regular file,
offset zero, exact size limit, logical sector size `L`, autoclear, no partition scan
and no second binding. Use a trusted local filesystem outside the guest ranges.
Sync new files and parent directories before attachment. Open the ESP read/write
and both disposable GPT files read-only after generation. Check the actual
[stacked limits and alignment][limits] after loading. Reject silent 4Kn to 512
translation, size rounding, unsupported direct I/O or a changed queue geometry.

### Why direct dm for v1

| Path | Benefit | Cost or failure mode | Decision |
|---|---|---|---|
| QEMU → dm, private read-only GPT loops | One kernel boundary for all guest data. No protocol hop. GPT edits fail. | Hole reads fail. A cross-boundary write can partly succeed. | **v1** |
| Direct dm, writable private GPT loops | Physical GPT remains unreachable even if the guest edits its own copy. | A resize can appear to succeed until restart and leave a filesystem expecting a larger volume. | Reject for v1. |
| QEMU → NBD worker → dm | Zero-filled probe reads, explicit GPT protection and validation before splitting. | Extra socket traffic, scheduling, possible copies, parser and failure recovery on every I/O path. | Optional hardening. |
| VMDK descriptor | Can describe offsets and private metadata without dm. | A stale offset into a whole-disk file breaks containment. [QEMU's VMDK parser][vmdk] accepts specific RW extent kinds. Do not assume portable read-only or zero extents. | Reject as the enforcement layer. |
| [QEMU libblkio][blkio] | Alternative asynchronous engines for a bounded device. | An I/O engine supplies neither partition selection nor claims. It would still need a safe backing map. | Benchmark later if direct I/O is a bottleneck. |

**Can a writable table use read-only loops?** The Linux 6.12 source indicates yes
for this specific combination. [Linear][linear-code] requests the table's writable
mode for every input. [dm opens by device number][dm-open]. The extra read-only
check in [the block open helpers][open] is in the by-path wrapper. The loop
driver's [open callback][lo-open] does not reject that mode. Configuring it with
a [read-only backing file][lo-config] sets `LO_FLAGS_READ_ONLY`, and the
[loop request handler][lo-write] fails writes with `EIO`. A generic read-only
block flag alone is insufficient. [The block layer][bio-ro] can merely warn.

This is a source-level conclusion, not a portable dm promise. On each supported
kernel, load the exact table over disposable fixtures, verify loop flags, reject
writes to **both** GPTs, check hashes, and prove ESP and guest writes and whole-map
flushes still succeed. Never probe with writes on a user's disk. Reject unsupported
kernels pending a reviewed alternative. Never silently switch to writable metadata.

### What a guest request can do

| Region | v1 read | v1 write |
|---|---|---|
| Confirmed guest partition | Same byte offset through dm | Ordinary guest I/O |
| Private ESP | Private FAT bytes | Only its private file |
| PMBR, either GPT or reserved padding | Generated bytes | Read-only loop rejects write |
| Hole | I/O error | I/O error |
| Out of range or misaligned | Reject | Reject |

[dm-error][dmsetup] with no backing arguments fails both ways. Free-space scans
can report bad sectors or mark a disk unhealthy. Test OVMF, Windows probes and
servicing before accepting a guest build. [dm-zero][zero] avoids those read errors
but silently drops writes. An uncapped sparse overlay would allow divergent layouts
and unbounded host space consumption.

[dm can split I/O at a target boundary][split]. A write spanning Windows and a
hole may change Windows before failing. Only writable bytes in the request can
change. This is containment, not transactional rollback. Disk Management, gdisk or
an update may also change guest files before a GPT edit fails. Record the failure,
stop for inspection and require native servicing if needed. Never replay guest
metadata or regenerate the live map from it.

**Later filter contract.** Use [QEMU's Unix NBD client][qnbd] with one authenticated
peer in a protected directory, no kernel NBD device and no reconnect to another
export. The sandboxed worker receives only the claimed dm descriptor, policy,
socket and supervisor channel. Bound negotiation, queue depth and transfer size.
Validate flags, opcode, logical alignment, nonzero data length, `offset ≤ D` and
`length ≤ D - offset` before dispatch. Split reads and synthesize zeros for holes.
Reject an entire NBD write unless it lies within a single writable extent. This
cannot undo earlier splits by QEMU or the guest. Advertise and implement FLUSH
and FUA with correct ordering across outstanding writes. Deny trim and write-zeroes,
fuzz the parser and stop on disconnect.

### Persistence contract with T8

Use an explicit raw node over QEMU's `host_device` backend with the claimed dm
descriptor. Disable format probing, backing chains and automatic read-only reopen.
Use [`cache=none`][qopts] semantics (direct I/O, writeback advertised, flushes
enabled). With `-blockdev` specify `cache.direct=on` and `cache.no-flush=off`
through the graph, `aio=native` on the host node and `write-cache=on` on
[virtio-blk][virtio]. [Native Linux AIO requires direct I/O][file]. Allow
`aio=io_uring` after the same tests. Neither setting requires serializing writes.

- Set [logical and physical block sizes][qprops] to `L` and `P`. Use
  `discard=ignore` and `detect-zeroes=off` on the backend and `discard=off`,
  `write-zeroes=off` on the device. No SCSI passthrough, TRIM, unmap, secure erase
  or arbitrary ioctls. Normal zero-filled data writes still obey the map.
- Use `werror=stop` and `rerror=report`. Report a hole read as a guest I/O
  error. Monitor block errors. Only continue past a read failure if the failing
  range is known to be a hole. If telemetry cannot distinguish a probe from a
  media error, pause. On a write or flush failure or lost supervision, stop and
  quarantine. Never resume against a replacement device.
- **Durability boundary.** Normal write completion can precede stable storage.
  A successful guest FLUSH must persist preceding completed writes. Force Unit
  Access (FUA) must persist the corresponding write before success. Do not assume
  [virtio feature negotiation][virtio-spec] includes a dedicated FUA bit.
  [QEMU 9.2 virtio-blk][virtio] handles FLUSH. Where native FUA is absent the
  guest stack must translate its durability requirement to an ordered flush.
  [QEMU's block layer][qio] can also emulate an internal FUA request by flushing.
  Reject a driver that loses either guarantee.
- Trace guest flush through QEMU to [block fsync][fops], [dm][dm] and
  [linear][linear-code], then to the physical device and [loop file sync][loop-code]
  for the writable ESP. Check the effective flags, ordering and error returns.
  [Linux cache control][cache] relies on truthful device capabilities. Block fsync
  can treat unsupported flush as success. Qualify only stacks with working barriers
  and reliable cache flushes or power-loss protection.

A crash can lose unflushed writes, in-flight operations and dirty guest RAM. No
specific loss of **properly flushed** data has been identified that requires a
server-side `fsync` after every write. Doing so would force even independent writes
to wait for storage latency. Reserve serialized write-through for diagnosis.

### Performance budget and benchmark

The expected extra work over plain raw virtio is a dm target lookup and remap,
plus splits at boundaries and flushes to multiple targets. Normal OS data bypasses the
loops. Expect low single-digit incremental throughput overhead on large sequential
I/O. Small synchronous writes and queue-depth-one latency are likely more sensitive
to virtualization and flush latency. Measure these predictions before claiming
near-native performance.

1. Use [fio][fio] on disposable test files only. Compare native and guest runs
   on the same machine and storage, one at a time. Use the same OS, filesystem,
   fio version, engine and direct-I/O workload where possible. For Windows compare
   native Windows with Windows under KVM. Never target raw hardware or a user's
   installation. Include a plain raw **test image** VM control with matching
   backing and geometry to isolate dm overhead from virtualization.
2. Precondition equal-sized files. Fix CPU allocation, power settings, storage
   cache policy and queue settings. Run 1 MiB sequential reads and writes, 4 KiB
   random reads, writes and 70/30 mixed I/O at depths 1 and 32. Add a separately
   verified flush-heavy workload (4 KiB writes, sync every 32 records). Check
   achieved queue depth and actual flushes. Compare native AIO and io_uring on
   the QEMU side while keeping the guest driver and jobs fixed.
3. Alternate run order, warm up for 30 seconds and measure five 60-second runs
   per case. Report median MiB/s, IOPS, p50/p99 completion and flush latency,
   CPU cost and spread. Publish guest/native and dm/plain-VM ratios. Investigate
   below 90% of native sequential throughput, over 5% incremental dm throughput
   loss or over 20% p99 regression versus plain virtio. These are proposed
   investigation thresholds. Never trade away flushes to meet them.

### First CI results

T32's `firewall-fio` job boots one small Linux guest twice on the same 256 MiB
disposable image: once on a plain loop device and once through a dm-linear map
of that loop (the firewall's data path). It also runs the same jobs natively on
the runner. Run of 2026-12-17 on a hosted Ubuntu runner, fio libaio with direct
I/O, 1-second warm-up and 3-second runs (shorter than the protocol above). MiB/s
for the 1 MiB jobs, IOPS for the 4 KiB jobs, p99 completion latency in µs:

| Job | Plain loop | dm-linear | dm / plain |
|---|---|---|---|
| 1 MiB read, depth 1 | 820 MiB/s, p99 30 | 936 MiB/s, p99 12 | 1.14 |
| 1 MiB write, depth 1 | 1992 MiB/s, p99 545 | 2026 MiB/s, p99 553 | 1.02 |
| 4 KiB random read, depth 1 | 8974 IOPS, p99 210 | 9220 IOPS, p99 173 | 1.03 |
| 4 KiB random write, depth 1 | 8169 IOPS, p99 218 | 8549 IOPS, p99 169 | 1.05 |
| 4 KiB 70/30 mixed, depth 1 | 7713 IOPS, p99 289 | 8307 IOPS, p99 171 | 1.08 |
| 1 MiB read, depth 32 | 3748 MiB/s, p99 12255 | 3737 MiB/s, p99 11993 | 1.00 |
| 1 MiB write, depth 32 | 2918 MiB/s, p99 19530 | 3099 MiB/s, p99 12780 | 1.06 |
| 4 KiB random read, depth 32 | 22372 IOPS, p99 2179 | 22086 IOPS, p99 2114 | 0.99 |
| 4 KiB random write, depth 32 | 19803 IOPS, p99 2474 | 20344 IOPS, p99 2277 | 1.03 |
| 4 KiB 70/30 mixed, depth 32 | 19277 IOPS, p99 2638 | 20074 IOPS, p99 2245 | 1.04 |
| 4 KiB writes, sync every 32 | 5340 IOPS, 501 syncs | 6391 IOPS, 599 syncs | 1.20 |

What this shows: the dm-linear remap costs nothing measurable here. Every ratio
is within run-to-run noise of 1.0, and none is below the 0.95 threshold above.

What it does not show, yet:

- **Near-native speed.** Hosted runners have no KVM, so the guest ran under TCG,
  and the loop device's backing file sat in the host's page cache. The guest
  numbers are therefore far above the runner's native disk (197 MiB/s 1 MiB
  reads, 5834 random-read IOPS at depth 1) and the guest/native ratio means
  nothing. The native-versus-VM comparison needs a real machine with KVM and
  the full protocol (five 60-second runs per case).
- **Windows.** The guest is a minimal Linux initramfs, not Windows with the
  virtio-win driver.

The raw fio JSON and guest consoles are uploaded as the job's
`fio-json-and-guest-console` artifact on every run.

## Ownership from confirmation through recovery

### Privilege boundary

Use a root-owned, socket-activated system service with a narrow [polkit][polkit] action
per launch. Authenticate the bus peer and active local session. Bind fresh administrator
authorization and explicit confirmation to a one-use plan digest, caller and expiry.
Show the source, writable partition IDs and sizes, omitted volumes and risk of guest
data loss. Expose only prepare-plan, confirm/start, status and stop by opaque ID.
The service independently resolves every ID and validates every interval. Refuse
user-supplied paths, dm tables, shell arguments, firmware images or arbitrary QEMU options.

Keep dm/loop control and lifecycle operations in this small service. Use fixed ioctls
or libdevmapper, root-owned private directories, descriptor-relative opens without link
following, and minimal capabilities and device access. Constrain the broad kernel admin
privilege needed for setup to the supervisor. Parse untrusted filesystems and boot data
in sandboxes. Give QEMU (and any later worker) separate unprivileged identities, private device
and mount views, syscall and device allowlists and no inherited management descriptors
[following QEMU's isolation guidance][qsecurity]. No setuid CLI, root QEMU, blanket
`pkexec` wrapper, disk-group membership or user-controlled privileged scripts.

### Acquire, verify, run

1. **Survey read-only.** Check the durable session registry first. Lock by stable hardware
   identity in Wada's registry to serialize sessions on one disk. This service
   lock does not claim the host's disk device. Bind a read-only
   source handle to device number, persistent ID, [disk sequence and geometry][ioctl],
   GPT IDs, full table hashes and kernel partition extents. Independently verify PMBR,
   both GPT headers, reciprocal positions, array bounds, matching arrays, CRCs, usable
   ranges and non-overlap of *all* entries. Cross-check partition offsets, sizes and
   parentage with sysfs. The [current reader][reader] checks the primary and can try
   different sector sizes for images. Do not rely on it alone for admission.
2. **Check use and exclude automount.** Require a complete view of mounts across
   namespaces, swap including swap files, holders/slaves, open users, aliases and the
   running OS. Treat unreadable evidence as busy. [Today's Linux scan][linux] is a
   starting point. Reject any guest member in use, even read-only. Never evict users.
   A mounted **host** ESP is fine because it is excluded. After confirmation but
   before creating devices, apply session-scoped automount suppression. Target
   stock Arch, Fedora and Ubuntu with their shipped security settings. No SELinux
   prerequisite and no disabling distribution protections. Record the previous
   settings and reverse Wada's changes on clean release.

   Install early udev rules with the package. Match registered source identities,
   the reserved dm UUID and session loop bindings before normal probes. Set
   [`UDISKS_IGNORE=1`][udisks] and [`SYSTEMD_READY=0`][ready] on synthetic
   devices. Apply the ignore hint to guest inputs too. Suppress kpartx, LVM/RAID
   discovery and duplicate filesystem links, and keep synthetic nodes
   root-only without seat ACLs. Check for explicit fstab/automount units and
   refuse conflicting configurations. Drain pending events and verify effective
   rules and aliases. A udisks hint cannot prevent a manual mount.
3. **Record and acquire.** Durably record intent, session UUID, source fingerprint,
   private file identities and planned resources before allocation. Sync each
   transition and its parent directory. Attach the loops and load the complete
   inactive table. Loading [claims the input partitions][dm-open]. A competing
   filesystem claim must fail or prevent acquisition. An `O_EXCL` probe on an
   input must close before dm can claim it. There is no atomic transfer. Repeat
   checks under the actual dm claims. Never substitute a whole-disk extent.
4. **Pin the output.** Activate under the rules and have the supervisor open the
   assembled device with `O_RDWR | O_EXCL | O_DIRECT`. [Linux uses the open file
   as holder][exclusive]. Retain that description and pass a duplicate via
   [QEMU `-add-fd`][add-fd] to the explicit host device node. QEMU's
   [fdset path][fdpath] selects a [matching access mode and direct-I/O flag][fdset].
   Verify use of that description and helper-held claim through teardown. Do not
   close and reopen by pathname. Abort if the backend needs a different open.

   Check the active table, exact dependencies, expected holders and open counts,
   loop flags, geometry and absence of unexpected child mappings or an inactive
   replacement table. [Kernel claim logic][claim] permits repeat claims by the
   same holder. Linux 6.12 dm uses a shared `_dm_claim_ptr`. A second dm mapping
   is possible. Never treat a successful exclusive open as the whole check.
5. **Last check before execution.** Start QEMU paused. Compare the claimed dm
   size, QEMU graph and guest capacity and sector settings against `D,L,P`.
   Virtio capacity is in 512-byte units. Repeat steps 1–2, including fresh NTFS
   state, source GPT hashes, kernel ranges, device identities and usage. Allow
   only this session's expected claims. Match the consent digest and verify both
   generated GPTs through the view. Use aligned direct reads and check coherence
   at handoff since disk, partition and dm nodes may have different cached views.
   Abort and require a new scan and consent on drift. Close inspection handles.
   Persist the running marker before releasing vCPUs.
6. **Revalidate while running.** Keep the disk lock, input claims, output
   descriptor and rules. Inhibit host sleep and hibernation. Subscribe before
   acquisition to device changes and mount events. On events and periodically,
   recheck the parent identity, source GPT and kernel extents, dm table and
   dependencies, loop bindings, claims, mounts, swap, holders and aliases.
   Reopen any read-only inspection handle against verified identity only. Never
   rebind a live target or run the shutdown check against a running Windows.
   On drift, monitor failure or a missed event stream, pause vCPUs, prevent new
   I/O, drain outstanding work if safe and enter recovery. Couple the VM to its
   supervisor with a service control group and watchdog.

**Residual risk.** Claims prevent conflicting kernel holders. They cannot exclude
every pre-existing descriptor, userspace filesystem, raw tool or another dm table.
A competing privileged writer could act between checks, even before a pause takes
effect. Monitoring can miss short-lived opens and cannot undo a write.
Reject known competing managers, warn against concurrent disk administration,
and disable affected configurations if ordinary host activity can double-mount
a guest. Stronger mediation belongs to the hardened profile.

### Stop and recover

- **Normal shutdown.** Wait for guest shutdown, stop new requests, drain, flush all
  targets and private state, and verify QEMU has exited. Use the retained dm
  descriptor for a final checked sync. Recheck guest shutdown state
  read-only under claim. Close the retained output descriptor, remove dm synchronously,
  then detach only owned loops and verify disappearance. [Loop detach can be lazy][loop].
  Keep automount suppression until release is verified. Delete disposable metadata,
  retain the private ESP and variables, sync the clean record, restore prior policy
  and release locks last. Repeat teardown safely after partial setup. If shutdown
  was unclean, retain the automount suppression and record quarantine instead.
- **Crash or busy removal.** Never force-remove, reload a live map or use global
  cleanup. A restarted supervisor reconciles the journal against the boot ID, service
  scope, process start identity, dm UUID, table, holders, open counts and loop backing
  inode/device. A surviving owner keeps its claims. Fence and stop it before cleanup.
  Quarantine mismatches, reused numbers, missing records, failed flushes and busy or
  unknown devices. Block new launches and report actionable recovery instead of
  deleting another user's resources.
- **Power loss.** Kernel mappings disappear on reboot. Persistent automount suppression and an
  early recovery unit must precede host activation of managed guest
  partitions. Treat any interrupted session as unclean even if no device remains.
  Never replay a saved map or assume a clean guest. Require new discovery, native
  shutdown/recovery by the owner when indicated and renewed confirmation. No automatic
  mount, fsck, repair, resume or rollback. A host journal cannot prevent a user from
  booting the other OS directly, which is why neither OS may hibernate during handoff.

## Windows host, phase 2

For a Linux guest whose partitions share a disk with Windows' data volumes,
[windows-host-vmware.md](windows-host-vmware.md) (T47 to T50) proposes a
generated and independently verified VMware descriptor instead of the
rejection below. It is under review.

Choose a bounded block server. [VirtualBox's raw partition documentation][vbox]
describes separate partitioning metadata, **all** entries visible, zeros and ignored
writes for excluded partitions, and a Windows path needing physical drive access.
Its partition-only relative mode is documented for Linux. A VMware raw VMDK could
describe selected extents and private sectors, but a descriptor is configuration.
An incorrect offset, stale descriptor or full-drive handle can defeat it. We have no
verified VMware guarantee for these boundaries. Reject both raw descriptor paths.

Use T4's [volume and extent inventory][windows] and T5's running-system check.
Resolve T16 first. Compare [disk partition layout][win-layout] with volume
enumeration. Exclude all host system, boot, pagefile and recovery storage. A
partition, a Windows volume and a drive letter are three different things.

| Windows observation | Required action |
|---|---|
| Exact single-extent volume exists, with or without a letter | Require it unused, obtain [`FSCTL_LOCK_VOLUME`][winlock], keep that handle through flush and shutdown and revalidate its extent. Dismount alone permits remount. |
| Linux-type partition appears in GPT but has no volume | There is no volume handle to lock. Refuse writable launch. Absence from enumeration does not prove exclusivity. |
| Partial, spanning, ambiguous or changing match | Refuse. Never force a dismount or offline a shared system disk. |

[Microsoft's GPT partition documentation][win-gpt] describes volume GUID paths
and `FindFirstVolume` enumeration for Basic Data partitions. Do not expect those
interfaces for the Linux filesystem type GUID
`0FC63DAF-8483-4772-8E79-3D69D8477DE4`. Actual
behavior across Windows versions and installed drivers remains unverified.

**Options for the no-volume case.** Investigate a partition-scoped handle that
both bounds I/O and excludes competing volume, raw, WSL and VM access. If that
cannot be demonstrated, evaluate a signed storage filter enforcing exclusive
ranges below those paths, with separate design and human review. Otherwise keep
this layout unsupported. A [physical-drive handle][win-open] plus arithmetic in
a server would leave the whole drive accessible to it and would not prove exclusion.
Never retag a partition just to obtain a lock.

Test with disposable GPT VHDX files on Windows. Compare Linux filesystem and
Basic Data types with identical contents, with and without drive letters where
possible. Record layout, enumerated paths, lock results and racing opens from
another process, WSL and a second VM. Verify bounded I/O and release after crash.
No successful volume lock alone proves protection from every raw access path.

Require checked volume-relative I/O, durable flushes and revalidation before
launch and during use. Serve the private GPT, ESP and bounded ranges over a local,
access-controlled transport. A QEMU/WHPX NBD client is a candidate if VMware or
VirtualBox lacks a safe adapter. Do not assume native NBD support in either. This may
change the [phase 2 backend order][roadmap] and requires review. Until Windows can
exclude competing writes to the actual Linux partitions and pass those tests,
offer diagnostics only.

## How to prove isolation without real disks

These are acceptance tests for the implementation. No passing boot substitutes for
the address-space checks.

1. **Pure planner.** Generate valid and malformed image layouts with gaps, sparse slot
   numbers, 512n/512e/4Kn, large LBAs, truncated arrays, conflicting copies, duplicate
   GUIDs and arithmetic near overflow. Decode the proposed table independently. Prove
   sorted rows cover exactly `[0,D)` once. Resolve every linear target recursively to
   its backing identity and interval. For each real row require a bijection with one
   approved partition of equal length and base, and prove the union equals `G`.
   Reject a parent disk, host alias, off-by-one, swapped target or backing file on a
   guest filesystem. Check both GPTs with an independent reader and compare every slot.
2. **Privileged Linux CI.** On disposable GitHub runners, use sudo only for a reviewed
   fixture harness. Use [the existing script][images] with `shut-down` for clean NTFS
   and `hibernated`, empty NTFS and BitLocker for refusal cases. Add sector-aware
   4Kn fixtures. Allocate fresh loops, verify their backing inode, size and session ID
   before use, and enable partition scanning only on the fixture source. Allow only
   descendants of these files. Never enumerate arbitrary disks as test targets, run a
   host scan, reuse pre-existing loops or perform global cleanup. Fail the required
   job if dm, loop or sector-size support is missing. Use an isolated disposable Linux
   VM on the runner where kernel policy or reboot tests require it.
3. **Read and write oracle.** Seed distinct canaries throughout the hidden ranges,
   slack and real ESP. Keep the physical GPT valid. Read every logical block of
   small fixtures. Compare readable bytes with the expected view and require errors
   for v1 holes (zeros through the later filter). Vary hidden contents and verify
   identical results. Trace requests below dm to prove no hidden reads.
   Exercise both ends of every row, crossing requests, invalid lengths, trim, unmap,
   zeroes, GPT rewrites and random I/O. Hash the **entire complement** of `G` in the
   source image before and after, including both GPTs. Check successful writes at
   exact guest-relative positions, private ESP persistence, unchanged generated GPT
   loops and no guest writes on failed admission. For a split v1 write, bound every
   changed byte to the writable intersection of the original request. For rejected
   NBD writes require no partial prefix.
4. **Races and recovery.** Inject a mount attempt from another namespace on a throwaway
   fixture, swap/holder conflicts, a second dm mapping, an automounter, duplicate UUID
   links, host ESP in use, stale names, replaced loop files, changed tables between
   scan and start and wrong QEMU capacity. On stock Arch, Fedora and Ubuntu prove
   that either admission fails or normal competing mounts fail. Test the fdset
   handoff without releasing the claim. Inject an unexpected privileged mapping
   during runtime and require detection, pause and quarantine. Measure the detection
   window separately from prevention. Race two launches. Kill each component at
   every transition, reboot the disposable host and repeat cleanup. Require no leak
   after clean shutdown and no premature release or cleanup of foreign resources.
5. **Durability and boot.** Trace flush/FUA to every writable target. Inject short I/O,
   ENOSPC, disconnect, lost flush and delayed errors with image-backed fault targets
   such as [dm-flakey][flakey]. Cut power to a disposable host VM using a model that
   discards volatile writes. Track numbered records and their completed FLUSH
   boundaries and FUA writes outside the simulated host. Verify those records after
   restart, allow loss of unflushed writes and check recovery gating. A process kill
   alone cannot simulate power loss. Boot OVMF under QEMU
   with software emulation where KVM is absent. Inspect guest geometry, IDs, boot path
   and feature negotiation. Use separately licensed disposable Windows images for BCD,
   servicing, recovery and native/VM handoff tests. Repeat with Linux UUID/LUKS fixtures
   for phase 2. Do not promote an untested configuration.

## Open questions and release gates

- Which disposable backing device exposes 512-byte logical sectors over real 4 KiB
  physical sectors? The loop harness checks reported geometry. A 512n pass leaves
  512e unverified until a runner actually exposes that combination.
- Can the supported Windows builds, virtio drivers and OVMF boot, reboot and service a
  private ESP with a new identity and immutable GPT, including 4Kn and Secure Boot?
  Verify qualified BCD references, updates that need recovery space and divergence
  handling before enabling each profile.
- Do hole read errors interrupt ordinary boot or maintenance? Do read-only GPT
  loops reject writes without interfering with flushes on each distribution kernel?
  If probes fail, evaluate the filter before supporting that guest.
- Can early rules and claims stop ordinary automounts across crash recovery on all
  three distributions, including userspace filesystems and stacked host roots (T17)?
- Which filesystems, controllers, guest drivers and QEMU builds pass crash testing
  with asynchronous I/O? What do the native and VM benchmarks show?
- Without a Windows volume, can a partition handle exclude WSL, raw opens and
  other VMs (T16), or is a filter driver required? Which backend provides a safe
  transport? Keep phase 2 read-only until resolved.

## Proposed implementation tasks for TASKS.md

Add these to the board after human design review. **review** requires a person before
merge. Keep T6 in progress through the Linux firewall work (steps 1–7). Use fixture
manifests until T7 is available. Step 8 belongs with T8 after T6 and T7.
Steps 9–10 are for phase 2. Steps 11–12 are separate hardening work.

| Order | Deliverable and exit condition |
|---|---|
| 1 | Validate both GPTs, sector geometry and kernel extents read-only. Reject ambiguous ownership, including T17/T18 cases. |
| 2 | Build the pure interval planner and in-memory GPT encoder. Prove coverage, identity and bounds with property tests. |
| 3 | **review** Build the disposable loop/dm CI harness and independent byte oracle with cleanup checks. |
| 4 | **review** Implement private metadata files and the T7 manifest validator. Verify size, IDs and BCD on images. |
| 5 | **review** Add the polkit service, durable session registry and early automount rules. Pass competing-mount tests. |
| 6 | **review** Create and verify the Linux mapping on fixtures. Prove claims, final revalidation and teardown under faults. |
| 7 | **review** Pass the claimed dm descriptor to QEMU. Verify read-only GPTs, async I/O, the byte oracle and flush boundaries. |
| 8 | **review** Integrate T7/T8/T9 and supervise shutdown and recovery. Pass OVMF boot, crash and servicing tests and publish fio results. |
| 9 | **review** Test Windows volume locks and transport on disposable images with T16. Document unsupported configurations. |
| 10 | **review** Implement the Windows volume adapter and verify Linux guest handoff with T10 against the same oracle. |
| 11 | **review** Prototype the optional NBD filter. Test boundary rejection, fault handling and measured overhead. |
| 12 | **review** Add optional mandatory access policy and test raw writers, containers and competing dm managers. |

[reader]: ../../crates/wada-core/src/gpt.rs
[linux]: ../../crates/wada-core/src/host/linux.rs
[windows]: ../../crates/wada-core/src/host/windows.rs
[images]: ../../scripts/make-test-image.sh
[roadmap]: ../DESIGN.md#roadmap
[gpt]: https://github.com/UEFI/UEFI-Specification-Release/blob/82804ed40f173589b372fa303d1e69956dcfa153/source/05_GUID_Partition_Table_Format.rst
[boot]: https://github.com/UEFI/UEFI-Specification-Release/blob/82804ed40f173589b372fa303d1e69956dcfa153/source/03_Boot_Manager.rst
[fat]: https://github.com/UEFI/UEFI-Specification-Release/blob/82804ed40f173589b372fa303d1e69956dcfa153/source/13_Protocols_Media_Access.rst
[bcd]: https://github.com/MicrosoftDocs/windows-driver-docs/blob/9200c269a81be4c37b92a989e67b0dc64833b7eb/windows-driver-docs-pr/devtest/changing-boot-parameters.md
[bcd-set]: https://github.com/MicrosoftDocs/windows-driver-docs/blob/9200c269a81be4c37b92a989e67b0dc64833b7eb/windows-driver-docs-pr/devtest/bcdedit--set.md
[wmi]: https://github.com/microsoft/wmi/blob/9c074dfba1640a5e5c9a9af32b03d52e34549ca7/server23h2/root/wmi/BcdDeviceQualifiedPartitionData.go
[phnt]: https://github.com/winsiderss/systeminformer/blob/4eae94e1156a472b92e3e81c95b501442e4402fd/phnt/include/ntbcd.h#L986-L1003
[fstab]: https://github.com/util-linux/util-linux/blob/master/sys-utils/fstab.5.adoc
[crypttab]: https://github.com/systemd/systemd/blob/main/man/crypttab.xml
[root]: https://github.com/torvalds/linux/blob/v6.12/block/early-lookup.c
[dmsetup]: https://github.com/lvmteam/lvm2/blob/main/man/dmsetup.8_main
[linear]: https://github.com/torvalds/linux/blob/v6.12/Documentation/admin-guide/device-mapper/linear.rst
[zero]: https://github.com/torvalds/linux/blob/v6.12/Documentation/admin-guide/device-mapper/zero.rst
[linear-code]: https://github.com/torvalds/linux/blob/v6.12/drivers/md/dm-linear.c
[dm]: https://github.com/torvalds/linux/blob/v6.12/drivers/md/dm.c
[limits]: https://github.com/torvalds/linux/blob/v6.12/drivers/md/dm-table.c
[loop]: https://github.com/util-linux/util-linux/blob/master/sys-utils/losetup.8.adoc
[loop-code]: https://github.com/torvalds/linux/blob/v6.12/drivers/block/loop.c
[cache]: https://github.com/torvalds/linux/blob/v6.12/Documentation/block/writeback_cache_control.rst
[claim]: https://github.com/torvalds/linux/blob/v6.12/block/bdev.c#L489-L556
[fops]: https://github.com/torvalds/linux/blob/v6.12/block/fops.c#L549-L569
[ioctl]: https://github.com/torvalds/linux/blob/v6.12/block/ioctl.c
[flakey]: https://github.com/torvalds/linux/blob/v6.12/Documentation/admin-guide/device-mapper/dm-flakey.rst
[nbd]: https://github.com/NetworkBlockDevice/nbd/blob/master/doc/proto.md
[qnbd]: https://github.com/qemu/qemu/blob/v9.2.0/docs/system/qemu-block-drivers.rst.inc
[qopts]: https://github.com/qemu/qemu/blob/v9.2.0/qemu-options.hx#L1575-L1611
[virtio]: https://github.com/qemu/qemu/blob/v9.2.0/hw/block/virtio-blk.c
[qprops]: https://github.com/qemu/qemu/blob/v9.2.0/include/hw/block/block.h
[qsecurity]: https://github.com/qemu/qemu/blob/v9.2.0/docs/system/security.rst
[polkit]: https://github.com/polkit-org/polkit/blob/master/docs/man/polkit.xml
[udisks]: https://github.com/storaged-project/udisks/blob/3189c93c5c3f04333ba3b096d8e4ca0d79270c1e/src/udiskslinuxblock.c#L923-L924
[vbox]: https://github.com/VirtualBox/virtualbox/blob/9bdaee97765206d907d6cc9268161ea33eeee003/doc/manual/en_US/dita/topics/rawdisk-access-disk-partitions.dita
[winlock]: https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/winioctl/ni-winioctl-fsctl_lock_volume.md
[vmdk]: https://github.com/qemu/qemu/blob/v9.2.0/block/vmdk.c#L1168-L1208
[blkio]: https://github.com/qemu/qemu/blob/v9.2.0/block/blkio.c
[dm-open]: https://github.com/torvalds/linux/blob/v6.12/drivers/md/dm.c#L721-L746
[open]: https://github.com/torvalds/linux/blob/v6.12/block/bdev.c#L993-L1051
[lo-open]: https://github.com/torvalds/linux/blob/v6.12/drivers/block/loop.c#L1703-L1716
[lo-config]: https://github.com/torvalds/linux/blob/v6.12/drivers/block/loop.c#L1068-L1086
[lo-write]: https://github.com/torvalds/linux/blob/v6.12/drivers/block/loop.c#L1886-L1897
[bio-ro]: https://github.com/torvalds/linux/blob/v6.12/block/blk-core.c#L502-L520
[split]: https://github.com/torvalds/linux/blob/v6.12/drivers/md/dm.c#L1729-L1771
[file]: https://github.com/qemu/qemu/blob/v9.2.0/block/file-posix.c#L681-L730
[virtio-spec]: https://github.com/oasis-tcs/virtio-spec/blob/master/device-types/blk/description.tex
[qio]: https://github.com/qemu/qemu/blob/v9.2.0/block/io.c#L1061-L1116
[fio]: https://github.com/axboe/fio/blob/master/HOWTO.rst
[win-layout]: https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/winioctl/ni-winioctl-ioctl_disk_get_drive_layout_ex.md
[win-open]: https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/fileapi/nf-fileapi-createfilew.md
[win-gpt]: https://github.com/MicrosoftDocs/sdk-api/blob/docs/sdk-api-src/content/winioctl/ns-winioctl-partition_information_gpt.md#L75-L95
[ready]: https://github.com/systemd/systemd/blob/main/man/systemd.device.xml
[exclusive]: https://github.com/torvalds/linux/blob/v6.12/block/fops.c#L585-L621
[add-fd]: https://github.com/qemu/qemu/blob/v9.2.0/qemu-options.hx#L559-L587
[fdpath]: https://github.com/qemu/qemu/blob/v9.2.0/util/osdep.c#L312-L332
[fdset]: https://github.com/qemu/qemu/blob/v9.2.0/monitor/fds.c#L410-L466
