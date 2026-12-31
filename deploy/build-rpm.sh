#!/usr/bin/env bash
# The package for StormCOS Lite, from the commit that is checked out:
#
#   deploy/build-rpm.sh OUTDIR
#
# It builds static programs without C, on stormrt, and leaves stormwifi-VERSION-RELEASE.x86_64.rpm
# in OUTDIR. It is not signed: the channel or the image build that takes it does that. A later
# commit's package is newer.
set -euo pipefail
umask 022
(($# == 1)) || { sed -n '2,8s/^# \{0,1\}//p' "$0" >&2; exit 2; }
mkdir -p "$1"
out=$(realpath "$1")
cd "$(dirname "$0")/.."
command -v rpmbuild >/dev/null || sudo -n dnf -y -q install rpm-build
target=x86_64-unknown-linux-gnu
stormrt=$(deploy/stormrt.sh)
# The unit tests once more, on the library that the programs ship with.
cargo --config "$stormrt/config.toml" test --locked --release --package stormwifi --package stormwifi-settings --target "$target"
cargo --config "$stormrt/config.toml" build --locked --release --package stormwifi --package stormwifi-settings --bins --target "$target"
programs=${CARGO_TARGET_DIR:-target}/$target/release

version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
commit=$(git rev-parse HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
release=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M%S).g${commit:0:12}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage=$work/stage
for program in stormwifid stormwifi; do
  "$stormrt/bin/stormrt-ld" check "$programs/$program"
  install -D -m 755 "$programs/$program" "$stage/usr/bin/$program"
done
# The page of the Settings app. Without Settings it is only a file.
page=$stage/usr/share/stormsettings/pages/wifi
"$stormrt/bin/stormrt-ld" check "$programs/wifi-page"
install -D -m 755 "$programs/wifi-page" "$page/wifi-page"
install -D -m 644 settings/manifest.toml "$page/manifest.toml"
install -m 644 settings/icons/signal-*.svg "$page/"
system=$stage/usr/lib/systemd/system
install -D -m 644 packaging/stormwifid.service "$system/stormwifid.service"
# Images are put together from packages alone, so the package itself says that it is started.
mkdir -p "$system/multi-user.target.wants"
ln -s ../stormwifid.service "$system/multi-user.target.wants/stormwifid.service"
install -d -m 700 "$stage/var/lib/stormwifi"
install -D -m 644 -t "$stage/usr/share/doc/stormwifi" README.md docs/api.md docs/networks.md docs/settings.md
install -D -m 644 LICENSE "$stage/usr/share/licenses/stormwifi/LICENSE"
python3 deploy/third-party.py "$target" >"$stage/usr/share/licenses/stormwifi/third-party.txt"
{
  printf '%s\nstormrt %s\n\n' "$(printf '=%.0s' {1..78})" "$(<deploy/stormrt.version)"
  cat "$stormrt".src/LICENSE*
} >>"$stage/usr/share/licenses/stormwifi/third-party.txt"
rpmbuild -bb --quiet --target x86_64 --define "_topdir $work/top" --define "_buildhost stormwifi.invalid" \
  --define "use_source_date_epoch_as_buildtime 1" --define "build_mtime_policy clamp_to_source_date_epoch" \
  --define "VERSION $version" --define "RELEASE $release" --define "COMMIT $commit" --define "STAGE $stage" \
  packaging/stormwifi.spec
rpm=$out/stormwifi-$version-$release.x86_64.rpm
install -m 644 "$work/top/RPMS/x86_64/stormwifi-$version-$release.x86_64.rpm" "$rpm"
# No image of Lite has a C library, and this must not bring one.
if rpm -qp --nosignature --requires --recommends "$rpm" | grep -E '^rtld|\.so|^(glibc|libgcc|musl)'; then
  echo "the package asks for a C library" >&2
  exit 1
fi
rpm -qp --nosignature --qf '%{NEVRA} %{VCS}\n' "$rpm"
rpm -qplv --nosignature "$rpm"
(cd "$out" && sha256sum "${rpm##*/}")
