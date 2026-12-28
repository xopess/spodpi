Name:           spodpi
Version:        2.0.0
Release:        1%{?dist}
Summary:        Linux desktop DPI bypass, encrypted DNS, AdBlock and split-tunnel VPN
License:        MIT
URL:            https://github.com/xopess/spodpi
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  cargo rust cmake pkgconf-pkg-config gtk4-devel libadwaita-devel
Requires:       gtk4 libadwaita systemd dbus polkit nftables iproute ca-certificates
Recommends:     wireguard-tools openvpn systemd-resolved

%description
Spodpi provides DPI strategies, encrypted DoH/DoT DNS with local AdBlock,
WireGuard and OpenVPN split/system-wide routing on the Linux desktop.

%prep
%autosetup -n spodpi-%{version}

%build
export SPODPI_PACKAGE_MANAGER=rpm
cargo build --locked --release --workspace

%install
install -Dm0755 target/release/spodpi-gui %{buildroot}%{_bindir}/spodpi-gui
ln -s spodpi-gui %{buildroot}%{_bindir}/spodpi
install -Dm0755 target/release/spodpi-daemon %{buildroot}%{_prefix}/lib/spodpi/spodpi-daemon
install -dm0755 %{buildroot}%{_sysconfdir}/spodpi %{buildroot}%{_prefix}/lib/spodpi/engines
printf 'rpm\n' > %{buildroot}%{_prefix}/lib/spodpi/.package-manager
install -Dm0644 packaging/systemd/spodpi-daemon.service %{buildroot}%{_unitdir}/spodpi-daemon.service
install -Dm0644 packaging/systemd/spodpi-boot.service %{buildroot}%{_unitdir}/spodpi-boot.service
install -dm0755 %{buildroot}%{_unitdir}/multi-user.target.wants
ln -s ../spodpi-boot.service %{buildroot}%{_unitdir}/multi-user.target.wants/spodpi-boot.service
install -Dm0644 packaging/systemd/spodpi.conf %{buildroot}%{_sysusersdir}/spodpi.conf
install -Dm0644 packaging/systemd/60-spodpi-wireguard.conf %{buildroot}%{_sysctldir}/60-spodpi-wireguard.conf
install -Dm0644 packaging/dbus/io.github.spodpi.Spodpi.conf %{buildroot}%{_datadir}/dbus-1/system.d/io.github.spodpi.Spodpi.conf
install -Dm0644 packaging/dbus/io.github.spodpi.Spodpi.service %{buildroot}%{_datadir}/dbus-1/system-services/io.github.spodpi.Spodpi.service
install -Dm0644 packaging/polkit/io.github.spodpi.Spodpi.policy %{buildroot}%{_datadir}/polkit-1/actions/io.github.spodpi.Spodpi.policy
install -Dm0644 packaging/io.github.spodpi.Spodpi.desktop %{buildroot}%{_datadir}/applications/io.github.spodpi.Spodpi.desktop
install -Dm0644 assets/io.github.spodpi.Spodpi.png %{buildroot}%{_datadir}/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png

%files
%license LICENSE
%doc README.md THIRD_PARTY_NOTICES.txt
%{_bindir}/spodpi-gui
%{_bindir}/spodpi
%{_prefix}/lib/spodpi/spodpi-daemon
%{_prefix}/lib/spodpi/.package-manager
%dir %{_sysconfdir}/spodpi
%dir %{_prefix}/lib/spodpi/engines
%{_unitdir}/spodpi-daemon.service
%{_unitdir}/spodpi-boot.service
%{_unitdir}/multi-user.target.wants/spodpi-boot.service
%{_sysusersdir}/spodpi.conf
%{_sysctldir}/60-spodpi-wireguard.conf
%{_datadir}/dbus-1/system.d/io.github.spodpi.Spodpi.conf
%{_datadir}/dbus-1/system-services/io.github.spodpi.Spodpi.service
%{_datadir}/polkit-1/actions/io.github.spodpi.Spodpi.policy
%{_datadir}/applications/io.github.spodpi.Spodpi.desktop
%{_datadir}/icons/hicolor/256x256/apps/io.github.spodpi.Spodpi.png
