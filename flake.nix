{
  description = "Spodpi — Linux DPI bypass, encrypted DNS, AdBlock and split-tunnel VPN";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      runtimeTools = with pkgs; [
        nftables
        iproute2
        systemd
        wireguard-tools
        openvpn
        gnutar
        gzip
        unzip
        iputils
        qrencode
      ];
      toolPath = pkgs.lib.makeBinPath runtimeTools;
    in {
      packages.${system}.default = pkgs.rustPlatform.buildRustPackage {
        pname = "spodpi";
        version = "2.0.1";
        src = ./.;
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = with pkgs; [ pkg-config cmake wrapGAppsHook4 ];
        buildInputs = with pkgs; [ gtk4 libadwaita glib gdk-pixbuf ];

        SPODPI_PACKAGE_MANAGER = "nix";
        SPODPI_ENGINES_DIR = "/var/lib/spodpi/engines";
        SPODPI_TOOL_PATH = toolPath;

        postInstall = ''
          mkdir -p $out/lib/spodpi $out/share/applications $out/share/icons/hicolor/256x256/apps
          mkdir -p $out/lib/systemd/system $out/share/dbus-1/system.d $out/share/dbus-1/system-services
          mkdir -p $out/share/polkit-1/actions $out/lib/sysusers.d $out/lib/sysctl.d
          mv $out/bin/spodpi-daemon $out/lib/spodpi/spodpi-daemon
          ln -s spodpi-gui $out/bin/spodpi
          printf 'nix\n' > $out/lib/spodpi/.package-manager

          substitute packaging/systemd/spodpi-daemon.service $out/lib/systemd/system/spodpi-daemon.service \
            --replace-fail "/usr/lib/spodpi/spodpi-daemon" "$out/lib/spodpi/spodpi-daemon" \
            --replace-fail "/usr/lib/spodpi/engines" "/var/lib/spodpi/engines" \
            --replace-fail "StateDirectory=spodpi" "StateDirectory=spodpi spodpi/engines"
          substitute packaging/systemd/spodpi-boot.service $out/lib/systemd/system/spodpi-boot.service \
            --replace-fail "/usr/bin/busctl" "${pkgs.systemd}/bin/busctl"
          substitute packaging/dbus/io.github.spodpi.Spodpi.service $out/share/dbus-1/system-services/io.github.spodpi.Spodpi.service \
            --replace-fail "/usr/lib/spodpi/spodpi-daemon" "$out/lib/spodpi/spodpi-daemon"

          cp packaging/systemd/spodpi.conf $out/lib/sysusers.d/
          cp packaging/systemd/60-spodpi-wireguard.conf $out/lib/sysctl.d/
          cp packaging/dbus/io.github.spodpi.Spodpi.conf $out/share/dbus-1/system.d/
          cp packaging/polkit/io.github.spodpi.Spodpi.policy $out/share/polkit-1/actions/
          cp packaging/io.github.spodpi.Spodpi.desktop $out/share/applications/
          cp assets/io.github.spodpi.Spodpi.png $out/share/icons/hicolor/256x256/apps/
        '';
        meta = with pkgs.lib; {
          description = "Linux desktop network profiles for DPI bypass, encrypted DNS, and split VPN";
          homepage = "https://github.com/xopess/spodpi";
          license = licenses.mit;
          platforms = platforms.linux;
        };
      };
    };
}
