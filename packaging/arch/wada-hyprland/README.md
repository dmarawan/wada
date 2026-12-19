# Choose the compositor for the guest

Use the package built against the repositories that supply the guest's
Hyprland. From a directory with just the current release, run **one** of

- Arch Linux — `sudo pacman -U ./wada-hyprland-arch-*.pkg.tar.zst`
- Omarchy stable — `sudo pacman -U ./wada-hyprland-omarchy-*.pkg.tar.zst`

Both install as `wada-hyprland`. Check with `wada-hyprland --version`.
Remove with `sudo pacman -R wada-hyprland`. If the distribution moves to a
different Hypr library ABI before the next release, rebuild from this
directory on that guest with `makepkg -si`. Never symlink different SONAMEs.

CI builds against Arch or Omarchy stable plus its matching Arch snapshot.
A change to the recipe, patches or Hypr packages invalidates the cache.
Both flavours run the same compositor and display test on every release.
