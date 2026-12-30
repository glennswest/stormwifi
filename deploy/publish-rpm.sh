#!/usr/bin/env bash
# Upload the package of a build that passed to `dev` of forge's channel `appstream`:
#
#   deploy/publish-rpm.sh tmp/guest-out/stormwifi-VERSION-RELEASE.x86_64.rpm
#
# The token is this project's own: STORMSTAR_TOKEN_FILE, or the file of that name on
# stormcentral. The same package again changes nothing; other bytes under a published name are
# refused. At the end the channel is asked what it serves.
set -euo pipefail
(($# == 1)) || { sed -n '2,9s/^# \{0,1\}//p' "$0" >&2; exit 2; }
url=${STORMSTAR_URL:-https://stormstar.storm1.g8.lo}
ca=${STORMSTAR_CA:-/etc/stormcentral/forges/forge1/ca.pem}
token=${STORMSTAR_TOKEN_FILE:-/etc/stormcentral/stormstar-forge1/tokens/stormwifi}
rpm=$1
[[ -s $token ]] || { echo "no upload token at $token" >&2; exit 1; }

query() { rpm -qp --nosignature --qf "$1" "$rpm"; }
[[ $(query '%{NAME}.%{ARCH}') == stormwifi.x86_64 ]] || { echo "$rpm is not stormwifi for x86_64" >&2; exit 1; }
commit=$(query '%{VCS}')
commit=${commit##*#}
[[ $commit =~ ^[0-9a-f]{40}$ ]] || { echo "$rpm names no commit" >&2; exit 1; }
git fetch --quiet origin main
git merge-base --is-ancestor "$commit" origin/main || { echo "$commit is not on main" >&2; exit 1; }
sha=$(sha256sum "$rpm" | cut -d' ' -f1)

# The token goes through a file descriptor, so that no process list has it.
curl -sS --fail-with-body --cacert "$ca" -H @<(printf 'Authorization: Bearer %s\n' "$(<"$token")") \
  -H 'Content-Type: application/x-rpm' --data-binary "@$rpm" \
  "$url/api/v1/channels/appstream/packages?sha256=$sha&source_repo=glennswest/stormwifi&source_commit=$commit"
echo
curl -sS --fail-with-body --cacert "$ca" "$url/api/v1/channels/appstream/packages/dev/x86_64" |
  python3 -c '
import json, sys
sha, commit = sys.argv[1:]
for each in json.load(sys.stdin):
    if (each["name"], each["upload_sha256"], each["source_commit"]) == ("stormwifi", sha, commit):
        print("appstream dev serves {name}-{version}-{release}.{arch}, sha256 {sha256}".format(**each))
        break
else:
    sys.exit("appstream dev does not serve the package")
' "$sha" "$commit"
