# Linux firewall service

After confirmation the supervisor stages private metadata, binds the pinned
files with LOOP_CONFIGURE, loads an inactive dm table and claims the active
output exclusively. A worker drops supplementary groups and changes to the
dedicated unprivileged `wada-vm` account before starting swtpm and QEMU.
The service checks the claimed file description with KCMP_FILE and repeats
admission while QEMU is paused. After the final checks
it records `Running` and resumes the guest (T32). When Windows shuts down,
or `stop` presses the VM's power button, the service syncs the disk,
seals the firmware variables and TPM state for the next boot, and releases
the mapping. A failed activation, drift or unverified
release leaves the disk guarded for recovery. Never remove a map by name
alone. The kernel loop and dm modules must be available before start.

The VM's display, sound and USB redirection go over SPICE (T44). The SPICE
socket stays in the `wada-vm`-owned state directory. `wada view` gets each
channel from the service as a passed socket and shows it with
`remote-viewer` in the desktop session; see
[docs/design/desktop-display.md](../docs/design/desktop-display.md).

## Package layout

Install as root on a systemd host with logind, polkit (including pkcheck),
dmsetup, udevadm and the systemd client utilities. The group `wada` controls who can
reach the socket. It grants no raw disk access. Only a local active user
who also owns the enrollment may prepare it.

| Source | Destination |
|---|---|
| wada-service binary | /usr/libexec/wada-service |
| systemd/wada.{socket,service} | /usr/lib/systemd/system/ |
| polkit/org.wada.firewall.policy | /usr/share/polkit-1/actions/ |
| udev/*.rules | /usr/lib/udev/rules.d/ |

Use root-owned files and parents without non-root write access. Provision
`/etc/wada/installations` (0700), `/etc/udev/rules.d` and the service's
persistent StateDirectory paths before enrollment. Enable the socket.
The registry must be on persistent local storage. Ensure the packaged and
persistent guest rules are available during early boot, including the
initramfs where applicable. Do not deploy for live guests until that ordering
and the T30 claims have been qualified.

Provision a locked system user `wada-vm` with KVM access via its primary
group, no disk group, no login shell and no other processes. Install QEMU
with its SPICE modules, OVMF, swtpm, passt for the default guest network
(see [guest-network.md](../docs/design/guest-network.md)) and a kernel with
kcmp support. Install
virt-viewer for `remote-viewer` on the desktop. Build without the test-only
`claimed-fixture` feature. The supervisor keeps the VM state parent
`/var/lib/wada/vms` and the TPM state parent `/var/lib/swtpm/wada` root-only.
Only each new 0700 leaf belongs to the worker. Ubuntu confines swtpm to
designated paths. The separate TPM directory uses its standard owner-only
rule without changing AppArmor. The worker receives pinned directories and
the claimed disk after confirmation. Neither the caller nor an enrollment
chooses the state paths.

## Enrollment and protocol

Create records with `sudo wada enroll` (T43). It finds the clean,
unmounted Windows system volumes, shows what the VM will and will not
reach, and runs `/usr/libexec/wada-service --enroll` as root. That mode
builds the private ESP with T7 and writes the record, then runs the same
survey a launch runs and removes both files if it fails. It only reads the
disk. `sudo wada enroll --remove <id>` undoes an enrollment unless a
session of it is unfinished; the VM's firmware variables and TPM state are
kept. `/etc/wada/enrolled/<id>` (0644) is an index that lets `wada start`
find the caller's enrollment; the service never reads it. The socket
caller cannot register a disk. Each root-owned 0600 file under
`/etc/wada/installations` has a random 32-character lowercase hex name.
Its JSON fields are as follows.

- `uid` is the numeric owner. `node` is one sysfs block basename. `wwid`
  must match the kernel's hardware identifier. This version requires a
  supported direct or single-LUKS host root and an unambiguous basic GPT installation.
- `gpt_sha256` is the lowercase SHA-256 over the logical PMBR block,
  primary header block, primary array, backup header block and backup
  array, in that order. Each array contains exactly the declared entries.
- `system` and `esp` are the uppercase partition GUIDs. `dedicated` is
  the array of independently verified MSR and recovery GUIDs.
- `private_guid` is the new ESP's 16-byte array in on-disk order.
  `private_sha256` authenticates the exact root-owned 0600 file
  `/var/lib/wada/private/<enrollment>.esp`. This is a pre-provisioned
  fixture contract pending T7 and T39. Hash equality alone cannot establish
  BCD correctness or bootability.

Send a single JSON object of up to 256 bytes per connection to the Unix
stream socket `/run/wada.sock`, shut down the write half and read one JSON
response through EOF. Use the same process for preparation and confirmation.
Every ID contains 32 lowercase hex digits. Unknown fields are refused.

| op | Other required fields | Result |
|---|---|---|
| prepare-plan | id (enrollment) | One-use session ID, digest, expiry, source and writable/omitted partition list |
| confirm-start | id (session), digest (64 lowercase hex digits) | Fresh administrator prompt, resurvey and staging |
| status | id (session) | Phase for the owner |
| stop | id (session) | Cancel a pending plan or cleanly release the verified mapping |

Show the user the entire proposal and risk before returning its digest.
Consent expires after 90 seconds of boot time including suspend. The
digest includes the caller's kernel credentials, PID start ticks, logind
session, hardware and file identities, plan and expiry. Even a denied
confirmation consumes the plan. A new service process cannot resume it.

## Recovery

The per-WWID lock inode is never unlinked. The latest durable JSON record
on that disk names the session, resource names and the precise rule text.
It records the ESP inode up front, and each new GPT inode immediately after
creation. Interrupted staging, release or policy changes block that disk.
On restart the service checks owner boot ID, PID and start ticks. A live
owner blocks reconciliation. Abandoned records are quarantined and no
resources are replayed or removed. Inspect the service journal and the
registry with an administrator. Never clear suppression based solely on a
missing process or a reused device number.

The privileged fixture job uses a backing-file selector in place of the
hardware WWID on its guest loop. It checks the packaged rules on a guest
partition, a synthetic loop and a dm node. The job tests daemon hints and
actual mount state on Ubuntu. It cannot qualify every desktop automounter,
distribution, reboot or race with a raw writer.
