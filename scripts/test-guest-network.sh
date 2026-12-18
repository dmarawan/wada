#!/usr/bin/env bash
# Runs the T46 guest network probe (wada-core host::qemu::net_tests) as the VM
# account, under the [Service] sandbox settings of the shipped wada.service.
# Usage: sudo scripts/test-guest-network.sh <wada-core test binary>
set -euo pipefail
binary=$1
unit=$(dirname "$0")/../packaging/systemd/wada.service
mapfile -t settings < <(sed -n '/^\[Service\]/,/^\[/p' "$unit" |
  grep -E '^[A-Za-z]+=' |
  grep -vE '^(ExecStart|User|Group|StateDirectory|StateDirectoryMode)=')
test "${#settings[@]}" -gt 5
properties=()
for setting in "${settings[@]}"; do
  echo "unit setting: $setting"
  properties+=(-p "$setting")
done
# ProtectHome hides the checkout; run a copy from a system path.
install -Dm755 "$binary" /usr/local/libexec/wada-network-test
systemd-run --wait --pipe --collect --quiet "${properties[@]}" \
  -p User=wada-vm -p Group=wada-vm \
  /usr/local/libexec/wada-network-test --ignored --exact \
  host::qemu::net_tests::guest_network --nocapture
