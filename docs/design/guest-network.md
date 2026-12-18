# Guest network (T46)

Each enrollment chooses what the VM can reach. `wada start` shows the choice
in the plan the user confirms, and `sudo wada enroll --network NAME` sets it.

| Name | What the guest reaches | How |
|---|---|---|
| `internet` (default) | The internet and the LAN | passt, run as `wada-vm` |
| `internet-and-host` | That, and services that listen only on the host's loopback, at 10.0.2.2 | QEMU user networking (`-netdev user`) |
| `none` | Nothing: the VM has no network adapter | |

Before T46 the guest had a restricted user-mode adapter that reached
nothing outside it.

## The default: passt

The worker starts passt next to swtpm, before QEMU, with the same
safeguards: a cleared environment, no new privileges, killed with the worker,
reaped when the VM ends. passt gets one end of a connected socketpair
(`--fd`), and QEMU the other (`-netdev stream,addr.type=fd`). `--fd` implies
a single client: passt creates no socket path another process could connect
to, and it exits when QEMU does. If passt has exited by the time QEMU's
monitor is ready, the VM does not start.

```
passt --foreground --quiet --fd N --no-map-gw --dns-forward 169.254.1.1 \
      --tcp-ports none --udp-ports none
```

- `--no-map-gw` turns off passt's mapping of the guest's gateway address to
  the host's loopback. Without it the guest could reach every service on the
  host's 127.0.0.1, such as databases, development servers and local admin
  pages.
- `--dns-forward 169.254.1.1` keeps DNS working when the host's resolver is on
  loopback, as with systemd-resolved's 127.0.0.53. The guest is then given
  169.254.1.1, and passt sends only DNS (ports 53 and 853) for that address
  to the host's resolver. Podman uses the same address. With a resolver on
  the LAN the guest is given that resolver.
- No ports are forwarded from the host into the guest.

What this does not do: the guest is not isolated from the LAN or from the
host's own network addresses. A host service that listens on all addresses
(0.0.0.0), not only loopback, is reachable through the host's LAN address,
as it is from any other machine on the LAN. Keeping those away from the
guest is the host firewall's job.

passt must be from 2025-04-15 or later: older releases drop a loopback
resolver when `--no-map-gw` is given, even with `--dns-forward`, and the
guest gets no DNS server. Arch's package is current; CI checks the
distribution's package against that date. Use the distribution's own package:
Ubuntu's AppArmor profile for passt matches its own binary, and a newer
binary under it fails to set up its sandbox.

## The service unit

`wada.service` used to allow only `AF_UNIX` and `AF_NETLINK` sockets. Every
process the service starts inherits that list, so the guest network could
not have opened an internet socket. The unit now also allows `AF_INET` and
`AF_INET6`, for passt or QEMU's user networking. The supervisor itself opens
no network sockets.

## Checks

- `host::qemu::tests::network_choices` checks QEMU's arguments for each
  choice, and that a missing or unexpected socket never falls back to
  another network.
- `boot_ovmf` boots once with passt and once with QEMU user networking, and
  checks that passt is running and then reaped.
- `host::qemu::net_tests::guest_network` (CI: `scripts/test-guest-network.sh`)
  runs Wada's exact passt command as `wada-vm` under the unit's own sandbox
  settings, and acts as a minimal guest over the socket. It checks DHCP, that
  DNS resolves through the advertised server, a TCP connection to the
  internet, and that a service listening only on the host's 127.0.0.1 is not
  reached through the gateway or the DNS address. A control run with the
  gateway mapping on must reach that service, so the check can tell.
  GitHub's runners use systemd-resolved, so CI covers the loopback-resolver
  case.

Not yet tested: a Windows guest using it.
