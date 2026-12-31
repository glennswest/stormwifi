#!/usr/bin/env bash
# The checks, then the test guest: a UEFI disk with a Linux kernel, mac80211_hwsim,
# hostapd, rustysd and the package of stormwifi, booted in QEMU (docs/testing.md).
#
#   SC_BUILD_OUT=tmp/guest-out.tar.zst SC_BUILD_OUT_TO=tmp/guest-out.tar.zst \
#       sc-build --wait deploy/test-guest.sh
#
# The same disk then boots on a pve test machine. hostapd is a binary of Fedora and is
# in this disk only. It is the access point, never a part of what stormwifi ships.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD

# --- the pins ---------------------------------------------------------------
KOJI=https://kojipkgs.fedoraproject.org/packages
LINUX=7.3.6-100.fc43
packages=(
  "kernel/7.3.6/100.fc43/x86_64/kernel-core-$LINUX.x86_64.rpm 0e6c084b89ef12fee918e15ddc99789db92f6996480f9fd1154c95e58e3657bb"
  "kernel/7.3.6/100.fc43/x86_64/kernel-modules-core-$LINUX.x86_64.rpm 03b13f04405398a479a9c82eeece99f3f5be8ca908943c5ce03caeef3dc341f0"
  "kernel/7.3.6/100.fc43/x86_64/kernel-modules-$LINUX.x86_64.rpm 3238d00684dfb52b4b6ceacd2c31024ccb891f61bfb59cc8254f821a577b7158"
  "kernel/7.3.6/100.fc43/x86_64/kernel-modules-internal-$LINUX.x86_64.rpm 6b923ac2bd653720e2023f554b2d35c45d18b6783ad94a6b62bad8fbf70c42e8"
  "hostapd/2.11/3.fc43/x86_64/hostapd-2.11-3.fc43.x86_64.rpm 48b07a4da1dc1e44beff33a0f568a9c79c371e18999be80473ec4fc40478b6b5"
  "libnl3/3.12.0/2.fc43/x86_64/libnl3-3.12.0-2.fc43.x86_64.rpm d28d9d20427f417a0626624f3c31b30d6d5b1f781acfce8ba0bca7cdad6b2c9c"
  "grub2/2.12/43.fc43/x86_64/grub2-efi-x64-cdboot-2.12-43.fc43.x86_64.rpm 16cb85e54723f2dd2eeb80af9ee2900dee738fe8fcb0e9d0b8f46056190df99b"
)
# StormCOS Lite's own DHCP client, in the layer of its administration tools.
STORMSHELL=7e1eebd5
ADMIN_LAYER=3af9abee
# Its service manager, which starts the unit.
RUSTYSD=698ccf27244671a57e4be5f43298ce28b494c4da
# -----------------------------------------------------------------------------

work=$root/tmp/guest
out=$root/tmp/guest-out
rm -rf "$work" "$out"
mkdir -p "$work/rpm" "$work/tree/modules" "$work/tree/usr/bin" "$out"
ln -s usr/bin "$work/tree/bin"
finish() { # whatever happened, hand over the log and the lock file
  local result=$?
  cp Cargo.lock "$out/" 2>/dev/null || true
  tar -C "$root/tmp" -S -I 'zstd -T0 -3' -cf "$root/tmp/guest-out.tar.zst" guest-out
  exit "$result"
}
trap finish EXIT

checked=pass
deploy/check.sh || checked=fail
locked=()
[[ ! -f Cargo.lock ]] || locked=(--locked)
cargo build "${locked[@]}" --package stormwifi-guest --release
echo "== the package =="
deploy/build-rpm.sh "$out"
release=${CARGO_TARGET_DIR:-target}/release

echo "== the guest =="
for line in "${packages[@]}"; do
  read -r path sha <<<"$line"
  curl -fsSL --retry 3 --retry-all-errors -o "$work/one.rpm" "$KOJI/$path"
  echo "$sha  $work/one.rpm" | sha256sum -c --quiet -
  (cd "$work/rpm" && cpio -idmu --quiet < <(rpm2cpio ../one.rpm))
done
modules=$work/rpm/lib/modules/$LINUX.x86_64
for name in rfkill libarc4 cfg80211 mac80211 mac80211_hwsim llc stp bridge veth bluetooth hci_vhci; do
  xz -dc "$(find "$modules" -name "$name.ko.xz" | head -1)" >"$work/tree/modules/$name.ko"
done
git clone --quiet --filter=blob:none --no-checkout https://github.com/glennswest/stormshell-admin.git "$work/admin"
git -C "$work/admin" checkout --quiet --detach "$STORMSHELL"
mkdir "$work/oci" "$work/tools"
tar -C "$work/oci" -xf "$work/admin/artifacts/stormshell-admin-candidate.oci.tar"
layer=$(find "$work/oci/blobs/sha256" -name "$ADMIN_LAYER*")
tar -C "$work/tools" -xzf "$layer"
install -m 755 "$(find "$work/tools" -type f -name recoverctl | head -1)" "$work/tree/bin/recoverctl"
ln -s recoverctl "$work/tree/bin/dhcp"

# The programs and the unit as they ship.
rpm2cpio "$out"/stormwifi-*.x86_64.rpm | (cd "$work/tree" && cpio -idm --quiet)
rmdir "$work/tree/var/lib/stormwifi"
git clone --quiet https://github.com/glennswest/rustysd.git "$work/rustysd"
git -C "$work/rustysd" checkout --quiet --detach "$RUSTYSD"
(cd "$work/rustysd" && CARGO_TARGET_DIR=$work/rustysd/target cargo build --locked --release --bin rustysd)
install -m 755 "$work/rustysd/target/release/rustysd" "$work/tree/usr/bin/rustysd"
ln -s rustysd "$work/tree/usr/bin/systemctl"
ln -s rustysd "$work/tree/usr/bin/journalctl"
install -m 755 "$release/stormwifi-guest" "$work/tree/init"
install -m 755 "$work/rpm/usr/bin/hostapd" "$work/rpm/usr/bin/hostapd_cli" "$work/tree/bin/"

echo "== the window of Settings =="
# The Settings app at the commit whose page API our page has, with our test in it. Its window's
# tests are inside the app, so ours goes there too.
settings=$(sed -n 's/^stormsettings-api = .*rev = "\([0-9a-f]\{40\}\)".*/\1/p' settings/Cargo.toml)
git clone --quiet https://github.com/glennswest/stormsettings.git "$work/settings"
git -C "$work/settings" checkout --quiet --detach "$settings"
cp test/window/wifi_window.rs "$work/settings/crates/stormsettings/src/"
printf '\n#[cfg(test)]\n#[path = "wifi_window.rs"]\nmod wifi_window;\n' >>"$work/settings/crates/stormsettings/src/app.rs"
(
  cd "$work/settings"
  # The app keeps what the test finds its controls by in a debug build only.
  CARGO_TARGET_DIR=$work/settings/target CARGO_PROFILE_DEV_OPT_LEVEL=1 CARGO_PROFILE_DEV_DEBUG=0 \
    cargo test --locked --package stormsettings --bin stormsettings --no-run --message-format=json-render-diagnostics
) >"$work/settings.json"
window=$(python3 -c '
import json, sys
found = [one["executable"] for one in map(json.loads, sys.stdin) if one.get("executable") and one["target"]["name"] == "stormsettings"]
print(found[-1])' <"$work/settings.json")
install -m 755 "$window" "$work/tree/bin/settings-window"
strip "$work/tree/bin/settings-window"
# What it draws with: a font, and the icons of the desktop.
font=google-noto-sans-vf-fonts
rpm -q --quiet "$font" || sudo -n dnf -y -q install "$font"
mkdir -p "$work/tree/usr/share/fonts" "$work/tree/usr/share/icons"
rpm -ql "$font" | grep '\.ttf$' | xargs -I{} cp {} "$work/tree/usr/share/fonts/"
desktop=$(sed -n 's/^stormdesk-theme = .*rev = "\([0-9a-f]\{40\}\)".*/\1/p' "$work/settings/Cargo.toml")
git clone --quiet --filter=blob:none --no-checkout https://github.com/glennswest/stormdesk.git "$work/desktop"
git -C "$work/desktop" checkout --quiet "$desktop" -- assets/icons/stormdesk
cp -r "$work/desktop/assets/icons/stormdesk" "$work/tree/usr/share/icons/"

for program in "$work/tree/init" "$work/tree/bin/"{rustysd,hostapd,hostapd_cli,settings-window}; do
  libraries=$(LD_LIBRARY_PATH=$work/rpm/usr/lib64 ldd "$program")
  if grep "not found" <<<"$libraries"; then exit 1; fi
  grep -o '/[^ ]*' <<<"$libraries" | sort -u | while read -r library; do
    case $library in
      */ld-linux*) install -D -m 755 "$library" "$work/tree/lib64/$(basename "$library")" ;;
      *.so*) install -D -m 755 "$library" "$work/tree/usr/lib64/$(basename "$library")" ;;
    esac
  done
done
python3 test/guest/initramfs.py "$work/tree" "$work/initramfs"

echo "== the disk =="
# 1 MiB, the EFI system partition, the state, and 1 MiB for the second table.
esp_mib=512
state_mib=32
image=$out/stormwifi-guest.raw
truncate -s $((esp_mib + state_mib + 2))M "$image"
sfdisk --quiet "$image" <<LAYOUT
label: gpt
start=1MiB, size=${esp_mib}MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
size=${state_mib}MiB, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4
LAYOUT
cat >"$work/grub.cfg" <<'MENU'
set timeout=0
menuentry "stormwifi test guest" {
  linux /linux console=ttyS0,115200 loglevel=4 panic=10 cfg80211.ieee80211_regdom=00
  initrd /initramfs
}
MENU
truncate -s ${esp_mib}M "$work/esp"
mformat -i "$work/esp" -F -v STORMWIFI ::
mmd -i "$work/esp" ::/EFI ::/EFI/BOOT
mcopy -i "$work/esp" "$work/rpm/boot/efi/EFI/fedora/gcdx64.efi" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$work/esp" "$work/grub.cfg" ::/EFI/BOOT/grub.cfg
mcopy -i "$work/esp" "$modules/vmlinuz" ::/linux
mcopy -i "$work/esp" "$work/initramfs" ::/initramfs
truncate -s ${state_mib}M "$work/state"
# Two networks as files, as a person or an image gives them (docs/networks.md).
mkdir -p "$work/var/stormwifi"
install -m 644 test/guest/networks/*.json "$work/var/stormwifi/"
mkfs.ext4 -q -F -L stormwifi -d "$work/var" "$work/state"
dd if="$work/esp" of="$image" bs=1M seek=1 conv=notrunc,sparse status=none
dd if="$work/state" of="$image" bs=1M seek=$((1 + esp_mib)) conv=notrunc,sparse status=none
(cd "$out" && sha256sum stormwifi-guest.raw | tee SHA256SUMS)

echo "== the boot =="
# The boot writes to a copy: the disk that goes on to the test machine is as made.
cp --sparse=always "$image" "$work/boot.raw"
ovmf=/usr/share/edk2/ovmf
cp $ovmf/OVMF_VARS.fd "$work/vars.fd"
verdict=0
python3 test/guest/boot.py "$work/boot.raw" $ovmf/OVMF_CODE.fd "$work/vars.fd" "$out/serial.log" 1500 || verdict=$?
# The pictures of the window, also of a test that failed.
dd if="$work/boot.raw" of="$work/state" bs=1M skip=$((1 + esp_mib)) count=$state_mib status=none
debugfs -R "rdump /pictures $out" "$work/state" 2>/dev/null || true
ls -l "$out/pictures" || true
((verdict == 0)) || exit "$verdict"
[[ $checked == pass ]] || { echo "the checks before the guest failed" >&2; exit 1; }
