# Spodpi

Spodpi, Linux masaüstü için yazılmış açık kaynaklı bir DPI aşımı, şifreli DNS, yerel AdBlock ve VPN yönlendirme uygulamasıdır. GTK4/Libadwaita arayüzü normal kullanıcı yetkisiyle çalışır; ağ kurallarını yöneten `spodpi-daemon` ayrı bir systemd servisi olarak çalışır ve yönetici onayı gereken işlemlerde Polkit kullanır. Telemetri göndermez.

> **English:** Spodpi is an open-source Linux desktop (GTK4/Libadwaita, Rust) and CLI application for DPI bypass (Zapret/ByeDPI), encrypted DNS (DoH/DoT), local AdBlock, WireGuard, OpenVPN, `sing-box`, and split/hybrid VPN routing.

**Güncel sürüm:** `2.0.1` · [Web sitesi](https://xopess.github.io/spodpi/) · [Yayınlar](https://github.com/xopess/spodpi/releases/tag/v2.0.1) · [Kurulum](#kurulum) · [Sorun giderme](#sorun-giderme)

---

## Özellikler

Aşağıdaki başlıklara tıklayarak v2.0.1 sürümündeki tüm özellikleri görebilirsiniz.

<details>
<summary><strong>Bağlantı modları ve DPI aşımı</strong></summary>

- **Zapret (`nfqws`)**: Sistem genelinde veya seçili servis/alan adları için TCP HTTP/TLS/WSS (80, 443, 2053, 2083, 2087, 2096, 8080, 8443, 8880), tarayıcı QUIC/HTTP3 ve Discord/STUN/WebRTC ses UDP (3478–3479, 19294–19344, 50000–65535) trafiğine ISS'ye özel 14–15 farklı DPI aşma yöntemi uygular.
- **ByeDPI (`ciadpi`)**: SOCKS5 destekleyen uygulamaları yerel proxy üzerinden çalıştırır.
- **Hibrit mod**: DPI aşımı açıkken seçtiğiniz hedefleri WireGuard veya OpenVPN tünelinden geçirir. Bölünmüş tünelleme açıkken Hibrit moda geçildiğinde VPN'in **Bölünmüş tünelleme listesini** mi yoksa **Hibrit profilini** mi kullanacağını seçebilirsiniz.
- **3. Nesil protokoller (`sing-box`)**: VLESS, Trojan, Hysteria2 ve Shadowsocks desteği sunar. Proxy modunda veya tüm sistemi kapsayan TUN (`spodpi-sb0`) modunda çalışabilir. Abonelik bağlantısından sunucu listesi çekip en düşük gecikmeli sunucuyu otomatik seçer.
- **Sadece DNS modu**: DPI veya VPN başlatmadan yalnızca şifreli DNS ve AdBlock çalıştırır.
- **Ana ekran izleme**: Anlık ping, bağlı kalma süresi, indirme/yükleme trafiği, engellenen reklam sayısı ve bağlıyken ayar değiştiğinde tek tıkla uygulayan "Şimdi Uygula" çubuğu içerir.

</details>

<details>
<summary><strong>VPN ve sızıntı koruması</strong></summary>

- **Çoklu WireGuard ve OpenVPN profilleri**: Birden fazla `.conf` ve `.ovpn` profili kaydedip aralarında geçiş yapılabilir; tekli veya `.zip` arşiviyle toplu içe aktarma desteklenir.
- **WireGuard QR kodu**: Kayıtlı WireGuard profillerini telefon veya başka bir cihaza aktarmak için QR kod üretir.
- **Smart Connect**: Kayıtlı VPN sunucularının erişim gecikmesini ölçüp en hızlısına otomatik bağlanır.
- **Kill Switch**: Sistem geneli VPN bağlantısı koptuğunda veya geçiş sırasında ağ trafiğini `nftables` ile fail-closed keser (özel portlu DoH/DoT uç noktaları desteklenir).
- **IPv6 sızıntı koruması**: VPN veya `sing-box` TUN açıkken dış IPv6 trafiğini engeller (`sing-box` IPv6 sunucularını otomatik muaf tutar).
- **Watchdog ve Failover**: Bağlantı koptuğunda otomatik yeniden bağlanır; birden fazla OpenVPN profili kayıtlıysa kopma halinde sıradaki profile geçer.
- **VPN hariç tutma (Bypass)**: Sistem geneli VPN veya `sing-box` TUN kullanırken seçtiğiniz alan adlarını ya da hazır Türkiye e-Devlet, banka ve alışveriş sitelerini tek tıkla VPN dışında bırakır.

</details>

<details>
<summary><strong>Şifreli DNS ve yerel AdBlock</strong></summary>

- **DoH ve DoT**: `systemd-resolved` üzerinden bölünmüş modda seçili alan adlarını, sistem genelinde tüm sorguları Cloudflare, Quad9, Google, AdGuard veya özel DoH/DoT sunucularına yönlendirir.
- **Yerel DNS AdBlock**: Reklam, izleyici, zararlı yazılım ve sosyal medya kategorilerini ayrı ayrı yönetir. OISD (Small/Big), StevenBlack, HaGeZi (Light/Pro), AdGuard DNS ve Türk Filtresi listeleri tek tıkla eklenebilir.
- **Canlı DNS sorgu geçmişi**: Yapılan DNS sorgularını canlı listeler; herhangi bir alan adını tek tıkla izinli listeye, engelli listeye, DPI'ya veya Hibrit VPN'e eklemeyi sağlar.
- **Özel yerel DNS kayıtları ve sızıntı testi**: Özel alan adı kayıtları tanımlanabilir, DoH sağlayıcıları hız açısından karşılaştırılabilir ve DNS/IPv6 sızıntı testi yapılabilir.

</details>

<details>
<summary><strong>Uygulama ve servis yönetimi</strong></summary>

- **Kurulu uygulama tarayıcısı**: Sistemdeki `.desktop` ve Flatpak uygulamalarını tarayıp tek tıkla ekler.
- **Canlı bağlantı tarayıcı**: Çalışan bir uygulamanın kurduğu dış bağlantıları tarayıp servis profiline veya Hibrit VPN listesine aktarır.
- **Cgroup2 ile doğrudan VPN veya çevrimdışı başlatma**: Seçili uygulamaları proxy ayarı yapmadan doğrudan VPN tünelinden (`spodpi-app.slice`) veya tamamen internetsiz (`spodpi-offline.slice`) çalıştırır.
- **Özel servis profilleri**: Mevcut servislerin alan adlarını ve IP/CIDR aralıklarını düzenleyebilir, yeni servis profili oluşturabilir ve listeleri `.txt` veya `.json` olarak dışa/içe aktarabilirsiniz.

</details>

<details>
<summary><strong>Testler, Auto-Pilot ve hızlı şablonlar</strong></summary>

- **Auto-Pilot**: Doğrulanmış en hızlı DoH sağlayıcısını ve bağlantınıza en uygun DPI stratejisini tek tıkla bulup uygular.
- **Dahili hız testi (Speedtest)**: Ping, indirme ve yükleme hızını ayrı bir pencerede ölçer.
- **MTU bulucu ve erişim testi**: Bağlantınız için en uygun paket boyutunu (MTU) belirler ve seçili sitelere erişimi doğrular.
- **Gizlilik ve Sağlık Puanı**: Eksik koruma ayarlarını (Şifreli DNS, AdBlock, IPv6 koruması, Watchdog) listeler ve tek tıkla açmayı sağlar.
- **İlk açılış rehberi ve şablonlar**: "Oyun & Discord", "Tam Gizlilik (VPN)" ve "Sadece Şifreli DNS" ön ayarlarıyla gelir; kendi ayarlarınızı şablon olarak kaydedebilirsiniz.

</details>

<details>
<summary><strong>Ağ paylaşımı, otomasyon, masaüstü ve CLI</strong></summary>

- **LAN Proxy, HTTP Proxy ve PAC**: Bağlantıyı aynı yerel ağdaki telefon veya TV cihazlarıyla paylaşır; bağlantı bilgisi ve PAC adresi için QR kod gösterir.
- **Otomasyon kuralları**: Belirli bir Wi-Fi ağına (SSID) bağlanınca, seçili bir uygulama açılınca veya belirlenen saatte bağlantıyı ve modu otomatik değiştirir; otomatik kapatma zamanlayıcısı içerir.
- **Masaüstü entegrasyonu**: Mod geçişli sistem tepsisi menüsü, masaüstü bildirimleri, kompakt/mini pencere modu, açık/koyu/sistem teması, Waybar modül çıktısı ve klavye kısayolları (`Ctrl+Enter`, `Ctrl+,`, `Ctrl+R`, `Ctrl+Q`).
- **Komut satırı (`spodpi`)**: Terminalden `up`, `down`, `toggle`, `mode`, `status` (`--json`), `logs`, `diagnose`, `test` ve `ping` komutlarıyla tam kontrol sağlar.

</details>

<details>
<summary><strong>Yedekleme, güncellemeler ve sistem kararlılığı</strong></summary>

- **Düz ve şifreli yedekleme**: Tüm ayarları düz `.toml` veya parola ile şifrelenmiş `.spodpi-enc` dosyası olarak yedekleyip geri yükler; profilleri veya tüm uygulamayı tek tıkla varsayılana sıfırlar.
- **İmzalı güncellemeler ve motor kurulumu**: Hakkında penceresinden Ed25519 + SHA-256 doğrulamalı sürüm denetimi yapar, kurulum türünü otomatik tanır. Sağ üstteki üç nokta menüsünden güncelleme kanalı/aralığı, Zapret ve ByeDPI tek tıkla kurulum/güncelleme ve imzalı profil kataloğu güncelleme/geri alma işlemleri yapılır.
- **Uyku/uyanma ve ağ toparlanması**: Bilgisayar uykudan uyandığında veya ağ arayüzü değiştiğinde etkin profili otomatik yeniden uygular.
- **Maskelenmiş tanılama raporu**: Kopyalanabilir tanılama raporlarında IP adresleri, alan adları, kullanıcı yolları ve parolalar otomatik gizlenir.

</details>

---

## Kurulum

Yayımlanan hazır paketler **Linux x86_64** ve **glibc 2.39+** içindir. Tüm dağıtımlarda kurulum için `systemd`, `dbus`, `polkit`, `nftables`, `iproute2`, `gtk4` ve `libadwaita` gerekir.

Kurulum sonrası [DPI motorları](#dpi-motorlarının-kurulumu) (Zapret / ByeDPI) uygulama içindeki **Hakkında → `⋮` menüsü** üzerinden tek tıkla kurulabilir.

<details>
<summary><strong>Debian ve Ubuntu (.deb paketi)</strong></summary>

[v2.0.1 yayınından](https://github.com/xopess/spodpi/releases/tag/v2.0.1) `spodpi_2.0.1-1_amd64.deb` dosyasını indirip kurun:

```sh
sudo apt install ./spodpi_2.0.1-1_amd64.deb
```

**Kurulan zorunlu paketler (`Depends`):**
- `libc6 (>= 2.39)`, `libgcc-s1`
- `libgtk-4-1`, `libadwaita-1-0`
- `systemd`, `dbus`, `polkitd | policykit-1`
- `nftables`, `iproute2`, `ca-certificates`

**Önerilen isteğe bağlı paketler (`Recommends`):**
- `wireguard-tools` (WireGuard tünelleri için)
- `openvpn` (OpenVPN tünelleri için)
- `systemd-resolved` (DoH/DoT şifreli DNS ve AdBlock için)

**Kaynaktan derleme bağımlılıkları (eski glibc kullanan sistemler için):**

```sh
sudo apt install build-essential pkg-config cmake libgtk-4-dev libadwaita-1-dev
```

</details>

<details>
<summary><strong>Arch Linux, CachyOS ve EndeavourOS (PKGBUILD / kaynaktan)</strong></summary>

**Seçenek 1 — `PKGBUILD` ile pacman paketi oluşturma (önerilen):**

```sh
git clone --branch v2.0.1 https://github.com/xopess/spodpi.git
cd spodpi/packaging/arch
makepkg -si
```

**Seçenek 2 — Doğrudan kaynaktan kurulum:**

```sh
sudo pacman -Syu --needed base-devel git rust cmake gtk4 libadwaita iproute2 nftables polkit
git clone --branch v2.0.1 https://github.com/xopess/spodpi.git
cd spodpi
cargo build --locked --release --workspace
sudo sh packaging/install.sh install
```

**Kurulan zorunlu paketler:**
- `ca-certificates`, `dbus`, `gcc-libs`, `gdk-pixbuf2`, `glibc`, `glib2`, `gtk4`, `libadwaita`, `hicolor-icon-theme`, `iproute2`, `nftables`, `polkit`, `systemd`, `xdg-utils`

**Derleme bağımlılıkları:** `cmake`, `rust`, `base-devel`

**İsteğe bağlı paketler (`optdepends`):**
- `wireguard-tools` (WireGuard profilleri)
- `openvpn` (OpenVPN profilleri)
- `iptables-nft` (isteğe bağlı izole Zapret yedeği)

> Daha önce `install.sh` ile kurulum yaptıysanız pacman paketine geçmeden önce `sudo sh packaging/install.sh uninstall` çalıştırın. Kullanıcı ayarlarınız korunur.

</details>

<details>
<summary><strong>Fedora ve RPM tabanlı dağıtımlar (spodpi.spec / kaynaktan)</strong></summary>

**Derleme ve çalışma zamanı paketleri:**

```sh
sudo dnf install gcc gcc-c++ pkgconf-pkg-config cmake cargo rust gtk4-devel libadwaita-devel \
  gtk4 libadwaita systemd dbus polkit nftables iproute ca-certificates
```

**İsteğe bağlı önerilen paketler:**

```sh
sudo dnf install wireguard-tools openvpn systemd-resolved
```

**Kurulum:**

```sh
git clone --branch v2.0.1 https://github.com/xopess/spodpi.git
cd spodpi
cargo build --locked --release --workspace
sudo sh packaging/install.sh install
```

RPM paketi oluşturmak için depodaki [packaging/rpm/spodpi.spec](packaging/rpm/spodpi.spec) tarifini `rpmbuild` ile kullanabilirsiniz.

</details>

<details>
<summary><strong>NixOS (flake.nix)</strong></summary>

Depo kökünde `x86_64-linux` için hazır [flake.nix](flake.nix) bulunur:

```sh
nix build github:xopess/spodpi/v2.0.1
```

**Flake içinde otomatik paketlenen araçlar:**
- Derleme: `pkg-config`, `cmake`, `wrapGAppsHook4`, `gtk4`, `libadwaita`, `glib`, `gdk-pixbuf`
- Çalışma zamanı (`SPODPI_TOOL_PATH`): `nftables`, `iproute2`, `systemd`, `wireguard-tools`, `openvpn`, `gnutar`, `gzip`, `unzip`, `iputils`, `qrencode`

Nix kurulumunda motor dizini salt okunur `/nix/store` yerine `/var/lib/spodpi/engines` olarak ayarlanır.

</details>

<details>
<summary><strong>AppImage + ayrı daemon (tüm dağıtımlar)</strong></summary>

[v2.0.1 yayınından](https://github.com/xopess/spodpi/releases/tag/v2.0.1) `Spodpi-x86_64.AppImage` ve `spodpi-daemon-2.0.1-linux-x86_64.tar.gz` dosyalarını indirin. Daemon paketini bir kez sisteme kurun:

```sh
tar -xzf spodpi-daemon-2.0.1-linux-x86_64.tar.gz
(
  cd spodpi-daemon-2.0.1-linux-x86_64
  sudo env SPODPI_RELEASE_DIR="$PWD/bin" sh packaging/install.sh daemon
)
chmod +x Spodpi-x86_64.AppImage
./Spodpi-x86_64.AppImage
```

FUSE yoksa `APPIMAGE_EXTRACT_AND_RUN=1 ./Spodpi-x86_64.AppImage` ile çalıştırın. AppImage sistemdeki yerel GTK4 ve libadwaita kitaplıklarını kullanır.

</details>

### DPI motorlarının kurulumu

Zapret (`nfqws`) ve ByeDPI (`ciadpi`) iki şekilde kurulabilir:

1. **Uygulama içinden (önerilen):** Sağ üstteki **Hakkında** simgesine tıklayın, açılan pencerede sağ üstteki **`⋮`** menüsünden **Zapret (nfqws) Kur / Güncelle** veya **ByeDPI (ciadpi) Kur / Güncelle** seçeneğini kullanın. Daemon ikiliyi resmi GitHub yayınından indirir, SHA-256 doğrulamasını yapar ve `/usr/lib/spodpi/engines/` altına kurar.
2. **Elle kurulum:** Resmi [Zapret](https://github.com/bol-van/zapret/releases) veya [ByeDPI](https://github.com/hufrea/byedpi/releases) arşivinden çıkan ikiliyi root sahipliğinde `/usr/lib/spodpi/engines/nfqws` veya `/usr/lib/spodpi/engines/ciadpi` konumuna koyup SHA-256 özetini `/etc/spodpi/engines.toml` dosyasına yazın ([örnek yapılandırma](packaging/engines.toml.example)).

### Paket imza doğrulaması

İndirdiğiniz yayın dosyalarını depodaki [Ed25519 açık anahtarıyla](packaging/release-public-key.pem) elle doğrulayabilirsiniz:

```sh
openssl pkeyutl -verify -pubin -inkey packaging/release-public-key.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --check --ignore-missing SHA256SUMS
```

---

## Komut satırı (CLI)

```sh
spodpi status [--json]            # Etkin profil, mod ve istatistikler
spodpi up | down | toggle         # Bağlan, durdur veya durumu değiştir
spodpi mode <dpi|hybrid|dns|wg|ovpn|singbox>
spodpi test | ping                # Erişim ve gecikme kontrolü
spodpi logs                       # Daemon günlükleri
spodpi diagnose                   # Sistem ve servis sağlık özeti
```

---

## Sorun giderme

<details>
<summary><strong>Sistem servisine ulaşılamıyor / Daemon çevrimdışı</strong></summary>

Servis durumunu ve günlükleri kontrol edin:

```sh
systemctl status spodpi-daemon.service
journalctl -u spodpi-daemon.service -b --no-pager
```

- Servis kapalıysa `sudo systemctl start spodpi-daemon.service` çalıştırın.
- AppImage kullanıyorsanız `spodpi-daemon-2.0.1-linux-x86_64.tar.gz` arşivinin ayrıca kurulu olduğundan emin olun.
- Arayüzdeki **Ayarlar → Sıfırlama ve Servis Onarımı → Uygulama sorunlarını düzelt** düğmesi `dbus` ve `spodpi-daemon` servislerini otomatik denetleyip yeniden başlatır.

</details>

<details>
<summary><strong>Yönetici (Polkit) parola penceresi açılmıyor</strong></summary>

- Spodpi arayüzünü `sudo` veya `root` ile değil, normal kullanıcı oturumundan başlatın.
- Masaüstü ortamınızda bir Polkit kimlik doğrulama ajanının (KDE `polkit-kde-agent`, GNOME, `lxqt-policykit` vb.) çalıştığından emin olun.

</details>

<details>
<summary><strong>Motor başlamıyor veya SHA-256 uyuşmuyor</strong></summary>

- Daemon güvenlik gereği her başlangıçta motor dosyasının root sahipliğini ve `/etc/spodpi/engines.toml` içindeki SHA-256 özetini doğrular.
- **Hakkında → `⋮` menüsü** üzerinden motoru yeniden kurun veya `sha256sum /usr/lib/spodpi/engines/nfqws` çıktısını `/etc/spodpi/engines.toml` ile eşleştirin.
- Başka bir araç aynı NFQUEUE numarasını kullanıyorsa çakışan servisi kapatın.

</details>

<details>
<summary><strong>Discord "Checking for Updates" ekranında kalıyor veya sesli sohbet bağlanmıyor</strong></summary>

- `resolvectl query updates.discord.com` çıktısında ISS'nin yönlendirme IP'si (ör. `195.175.254.2`) görünüyorsa **DNS & AdBlock** sekmesinden **TLS üzerinden DNS (DoT)** veya **HTTPS üzerinden DNS (DoH)** açın (Quad9 veya Cloudflare).
- Tarayıcıda QUIC engelleme seçeneğinin (**Engelle · Tarayıcıyı TCP/TLS'ye zorla**) açık olduğundan emin olun; bu ayar Discord ses UDP portlarına dokunmaz.
- ByeDPI (SOCKS5) kullanıyorsanız uygulamanın SOCKS5 UDP ASSOCIATE desteğini kontrol edin veya Discord için Zapret / cgroup2 VPN kullanın.

</details>

<details>
<summary><strong>Hibrit VPN ile Bölünmüş tünelleme birlikte kullanıldığında siteler VPN'den geçmiyor</strong></summary>

- Bölünmüş tünelleme açıkken Hibrit moda geçildiğinde çıkan **Hibrit VPN Kapsamı** penceresinde:
  - **Siteler ve Uygulamalar** sekmesindeki hedeflerin VPN'den geçmesini istiyorsanız **Bölünmüş tünellemeye göre VPN kullan** seçeneğini seçin.
  - Yalnızca **VPN → Hibrit VPN** listesindeki sitelerin VPN'den geçmesini istiyorsanız **Hibrit profilini kullan** seçeneğini seçin.

</details>

<details>
<summary><strong>Kill Switch açıkken internet gelmiyor veya VPN bağlanamıyor</strong></summary>

- Kill Switch, VPN bağlantısı koptuğunda sızıntıyı önlemek için ağ trafiğini kasıtlı olarak keser.
- Bağlantıyı tamamen bırakmak için arayüzde **Durdur**'a basın; acil durumda `sudo systemctl stop spodpi-daemon.service` tüm Spodpi `nftables` tablolarını temizler.
- OpenVPN/WireGuard 20 saniye içinde el sıkışamıyorsa `Günlükler` sekmesinden sunucu erişilebilirliğini kontrol edin.

</details>

<details>
<summary><strong>Şifreli DNS veya AdBlock çalışmıyor</strong></summary>

- Alan bazlı DoH/DoT ve yerel AdBlock için sistem çözümleyicisinin `systemd-resolved` (`127.0.0.53`) üzerinden geçmesi gerekir.
- Düz `/etc/resolv.conf` veya `systemd-resolved` olmadan yalnızca NetworkManager kullanan sistemlerde **Sistem DNS'i** kullanın veya `systemd-resolved` entegrasyonunu etkinleştirin.
- DNS ayarları takılı kalırsa **DNS & AdBlock → Önceki DNS ayarlarına dön** düğmesini kullanın.

</details>

<details>
<summary><strong>Pencereyi kapattım ama Spodpi hâlâ aktif</strong></summary>

- Bu beklenen arka plan davranışıdır. Pencere kapandığında veya **Çıkış** yapıldığında etkin ağ profili kesilmez. Profili kapatmak için sistem tepsisinden veya uygulamayı yeniden açıp **Durdur** düğmesine basın.

</details>

<details>
<summary><strong>AppImage açılmıyor</strong></summary>

- `ldd --version` ile `glibc 2.39+`, sistemde `gtk4` / `libadwaita` ve FUSE desteğini kontrol edin. FUSE yoksa `APPIMAGE_EXTRACT_AND_RUN=1 ./Spodpi-x86_64.AppImage` ile çalıştırın.
- Başarısız bir AppImage güncellemesi sonrası önceki çalışan dosya aynı dizinde gizli `.previous` olarak korunur.

</details>

Sorun bildirirken **Günlükler → Tanılama Raporunu Kopyala** düğmesini veya `spodpi diagnose` çıktısını paylaşabilirsiniz; kişisel bilgiler ve anahtarlar otomatik maskelenir.

---

## Kaldırma

Önce uygulamada **Durdur**'a basın; sistem açılışında başlatma açıksa kapatıp kaydedin.

- **Debian / Ubuntu:** `sudo apt remove spodpi`
- **Arch Linux:** `sudo systemctl stop spodpi-daemon.service spodpi-boot.service && sudo pacman -R spodpi`
- **Betikle kurulan uygulama veya ayrı daemon:** `sudo sh packaging/install.sh uninstall`
- **AppImage:** Dosyayı silmeniz yeterlidir.

Kullanıcı ayarları `${XDG_CONFIG_HOME:-$HOME/.config}/spodpi`, sistem yapılandırmaları `/etc/spodpi` ve daemon verileri `/var/lib/spodpi` altında saklanır.

---

## Geliştirme

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

---

## Lisans

Spodpi [MIT](LICENSE) lisansıyla dağıtılır. Üçüncü taraf Rust bağımlılıklarının lisans bildirimleri [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) dosyasındadır. Zapret ve ByeDPI kendi lisanslarıyla ayrı dağıtılır.
