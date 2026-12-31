# Made by deploy/build-rpm.sh, which gives VERSION, RELEASE, COMMIT and STAGE.
%global debug_package %{nil}
%global __os_install_post %{nil}
# rpmbuild asks for a loader that reads this table, which static programs have too.
%global __requires_exclude ^rtld\\(GNU_HASH\\)$
Name: stormwifi
Version: %{VERSION}
Release: %{RELEASE}
Summary: Wi-Fi: the supplicant, the connection service and its command line
License: MIT
URL: https://github.com/glennswest/stormwifi
VCS: git:https://github.com/glennswest/stormwifi#%{COMMIT}
Requires: filesystem
# `dhcp`, which gets the address.
Requires: stormshell-recoverctl

%description
stormwifid joins open, WPA2-Personal and WPA3-Personal networks over nl80211, and
remembers them. stormwifi is its command line, and the Settings app gets a Wi-Fi page.
Static programs in Rust.
Built from commit %{COMMIT}.

%install
cp -a %{STAGE}/. %{buildroot}/

%files
%attr(0755,root,root) /usr/bin/stormwifid
%attr(0755,root,root) /usr/bin/stormwifi
/usr/lib/systemd/system/stormwifid.service
/usr/lib/systemd/system/multi-user.target.wants/stormwifid.service
%dir /usr/share/stormsettings/pages/wifi
%attr(0755,root,root) /usr/share/stormsettings/pages/wifi/wifi-page
/usr/share/stormsettings/pages/wifi/manifest.toml
/usr/share/stormsettings/pages/wifi/signal-*.svg
%dir %attr(0700,root,root) /var/lib/stormwifi
%dir /usr/share/doc/stormwifi
/usr/share/doc/stormwifi/*
%dir /usr/share/licenses/stormwifi
/usr/share/licenses/stormwifi/*
