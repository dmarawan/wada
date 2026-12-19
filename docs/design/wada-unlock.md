# Unlock the guest root in the Wada window

**Proposal for human review. No boot or unlock changes are enabled.**
For a shared-disk Hyper-V boot with the Wada viewer, show a single
host-drawn passphrase prompt before the desktop. Send one answer to a
short-lived agent in the initramfs. Linux still owns the keyslots, unlock
policy and result. VMConnect remains the recovery route.

## Scope and trust

Support one explicitly enrolled LUKS root, one interactive passphrase,
and one cold mode B boot first. Require an opt-in at preparation and at
start, with the expected partition GUID, LUKS UUID and mapper name checked
against the prepared configuration. No keyfile, token, detached header,
multiple prompts, resume, unattended unlock or persistent password store.
Keep existing console behavior for unsupported layouts, native boots,
ordinary VM boots and restarts inside the VM.

The Windows host, hypervisor, selected viewer build, boot artifacts and
early Linux environment must be trusted with the password. A compromised
host can read VM memory. The Hyper-V peer VM ID limits which VM can call
the service. It cannot authenticate a process, attest the boot chain or
distinguish a real initramfs from malicious code in that VM. Do not
describe this as protection against a compromised guest. Make the
expected boot identity and this risk explicit at enrollment. Anyone who
cannot trust the Windows host should use a different boot environment.

The display protocol stays pixel-and-input only. Never prompt on the
basis of a guest frame, a guest-supplied message string, a login prompt
or a reconnect. Never forward keys from the desktop path into an unlock
request. After the first desktop connection, a prompt drawn in the guest
is **never** the Wada unlock UI.

## One boot, one route

1. Before starting the VM, validate enrollment, check the boot image and
   verify that the VM is off. Select a dedicated Hyper-V socket service
   with a Linux vsock port distinct from both NBD and display. Reserve
   it exclusively for this VM. Refuse collisions or an existing unrelated
   registration. Record registration ownership before changing it.
2. Start the trusted viewer before boot. Open the listener for the exact
   configured VM ID, verify the peer ID again on accept, and reject
   wildcard peers. Require readiness before offering window unlock.
   Use an inherited anonymous pipe restricted to the new viewer for
   lifecycle signals from the VM owner. No password passes through the
   CLI, broker, disk server or that pipe. Failure to open the service
   selects the console before boot.
3. Enable the agent only on this generated boot entry. The kernel command
   line carries routing information only. Require Hyper-V, the opt-in
   marker and successful attachment of the expected mode B export.
   The agent uses AF_VSOCK to host CID 2. Neither peer listens on IP.
4. Bind the request to the boot. The VM owner generates a random 32-byte
   capability in memory and gives it to the viewer through the private
   pipe and to the early guest through the **first** authenticated-by-VM-ID
   disk connection, before NBD transmission. This requires a separately
   reviewed, explicitly negotiated private NBD option. It carries only
   the capability, never the passphrase. Consume it once, even on failure.
   Reconnects, ordinary boots and later clients must never obtain it.
   Without this binding use VMConnect. Never put the capability in
   a file, boot image, environment variable or command line.
5. The viewer issues a fresh random challenge per request. Use an
   established authenticated channel implementation with a one-boot
   pre-shared key, for example TLS 1.3 external PSK with ephemeral key
   exchange, no early data, tickets or resumption. Require proof of the
   capability before accepting a prompt. No code to type or certificate
   enrollment. The capability protects against a later client replaying
   an earlier request. It cannot defeat a malicious first boot client.
   Selecting and testing a small compatible library on both ends is a
   prerequisite. No custom cryptography.
6. On success, cancellation, timeout, console takeover, viewer exit,
   loss of the owner pipe, VM reset or first desktop connection, close
   the prompt and listener permanently for this boot. Retire the
   capability and wipe buffers. A dropped viewer must never stop NBD,
   release partition locks or restart a VM. The owner opens VMConnect
   for recovery if boot still needs interaction.

## Prompt and exchange

Use fixed host text with the enrolled Linux name and expected volume
identity from local state. Display a separate native dialog in the Wada
window before accepting any guest pixels. Keep the title and recovery
control outside guest content. Require explicit focus and submission.
Disable display shortcut capture, clipboard, paste, history, completion,
logging, accessibility value exposure and remote input forwarding during
this phase. No passphrase reveal. Cancel on focus loss, host lock or
suspend. Test accessibility with a password control that exposes its
label and role without revealing its value.

Use a versioned, length-prefixed protocol over the separate authenticated
connection. Bound each message to 1 KiB before allocation. Accept only
the following order, with exact payload lengths and a fresh 32-byte
challenge echoed in every response.

| Sender | Message | Required checks |
|---|---|---|
| Viewer | Challenge | One per attempt, within the boot deadline |
| Agent | Request | Matching challenge, enrolled UUID and attempt number 1–3 |
| Viewer | Answer or Cancel | One UTF-8 byte string of 1–512 bytes or no answer |
| Agent | Result | Success, wrong passphrase or terminal failure only |

Reject malformed text, embedded NUL or line breaks, overflow, duplicates,
stale challenges, unsupported versions and unexpected messages. Preserve
Unicode and whitespace exactly. Never normalize or truncate. Confirm the
same bytes unlock via console on a disposable fixture. The guest enforces
the smaller of its existing attempt budget and three. Retry only on an
explicit wrong-passphrase result, with a new challenge and empty input.
A lost result never justifies resubmitting a password.

Allow at most 15 seconds for initial rendezvous after disk attachment,
five seconds for any partial message, and 120 seconds overall including
typing. Stop remote input on timeout. A single guest-side arbiter owns
the active prompt. Finish or cancel the in-progress unlock attempt and
check the expected mapping before transferring control to the console.
Never run two unlockers or reset a retry budget on fallback.

Use bounded, explicitly zeroized memory at both ends. Lock secret pages
where supported and exclude them from dumps. Avoid immutable strings,
shell interpolation, process arguments, temporary files and inherited
handles. Feed the local unlock provider by a private descriptor with
explicit byte length. Close it on every path. Wipe UI state, conversion
buffers and transport secrets on submission or cancellation. OS and TLS
copies may remain. Review that residual risk before shipping.

## Which password agent

The current [mode B](windows-host-hyperv.md) path uses mkinitcpio
**busybox** with `wada-nbd` before `encrypt`. There is no systemd password
agent there. First prototype an opt-in adapter at the existing
`encrypt` prompt boundary, after NBD and before root lookup. Keep stock
device resolution, activation options, mapping checks, retries and local
fallback. Never globally replace cryptsetup or patch a package-owned
hook in place. Verify the exact installed hook supports a safe handoff.
If necessary, generate a version-checked private hook in the prepared
image with the original available for normal boots. Fail admission to
window unlock if equivalence cannot be demonstrated. Never just open a
second mapping and hope the stock hook skips it.

A later systemd initramfs could use the
[password agent protocol](https://systemd.io/PASSWORD_AGENTS/).
Require a verified root-owned request from the expected cryptsetup unit,
check lifetime and destination, refuse other requests, and arbitrate
with console and splash agents. Never relay arbitrary ask-password files.
That route also needs independent systemd support for mode B attachment.

## Reversibility and release gates

- Record package files in pacman. Preview and confirm any native prepare
  change separately. Journal original contents, hashes, hook order,
  generator and rebuild intent before mutation. Undo only unmodified
  Wada changes and regenerate the native images. Refuse unknown versions.
- Record the host registration and per-boot artifacts before creation.
  Remove only verified owned state after shutdown or on crash recovery.
  Never delete another service or write a secret into a recovery record.
  Full uninstall must leave console boot working.
- Unit-test the state machine, bounded parsers, redaction and cancellation
  at every transition. Simulate stale peers, wrong VM IDs, expired keys,
  replay, late desktop clients and a second prompt. Verify no secrets in
  logs, argv, environment, captures, journals or generated images.
- Boot disposable encrypted image fixtures with synthetic credentials.
  Test successful unlock, wrong input, native and VM console fallback,
  failure during activation, socket loss, viewer crash, timeout and
  reboot. Verify one mapping, unchanged keyslots and header, no writes
  outside the fixture, and uninterrupted NBD ownership.
- Require human review of the agent, secret handling, service lifetime,
  disk-protocol negotiation and rollback **before implementation** and
  again before merging disk-path changes. Resolve the busybox handoff,
  transport library footprint, secure UI behavior and console races
  with fixtures first. No real-machine password trial at this stage.

References include [Hyper-V sockets](https://learn.microsoft.com/windows-server/virtualization/hyper-v/make-integration-service),
[TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) and
[mkinitcpio hooks](https://wiki.archlinux.org/title/Mkinitcpio#HOOKS).
