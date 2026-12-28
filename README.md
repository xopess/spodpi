# Spodpi

Spodpi, Linux masaüstünde seçili servisler için DPI stratejileri ve bölünmüş yönlendirme sunan, Türkçe arayüzlü bir uygulamadır. GTK4/libadwaita arayüzü normal kullanıcı yetkisiyle çalışır. Ağ kurallarını ayrı bir systemd servisi yönetir ve yönetici onayı gereken işlemlerde polkit kullanır. Spodpi telemetri göndermez.

**Güncel kararlı sürüm 2.0.0** · [Paketleri indir](https://github.com/xopess/spodpi/releases/tag/v2.0.0) · [Sorun giderme](#sorun-giderme)

## Özellikler

| Özellik | Ne işe yarar |
| --- | --- |
| **Zapret / nfqws** | TCP HTTP/TLS/WSS (80, 443, 2053, 2083, 2087, 2096, 8080, 8443, 8880), tarayıcı QUIC ve Discord/STUN/WebRTC ses UDP (3478–3479, 19294–19344, 50000–65535) trafiğine ISS’ye özel 14–15 farklı DPI aşma yöntemi uygular. |
| **ByeDPI / ciadpi** | SOCKS5 destekleyen uygulamaları yerel bir proxy üzerinden çalıştırır. UDP desteği istemcinin SOCKS5 UDP ASSOCIATE davranışına bağlıdır. |
| **Şifreli DNS** | systemd-resolved üzerinden bölünmüş modda seçili alanları, sistem genelinde ise tüm DNS sorgularını Cloudflare, Quad9, Google veya AdGuard’a DoH ya da DoT ile yönlendirir. |
| **WireGuard** | Seçili alanların çözümlenen IP adreslerini ayrı bir tünele yönlendirir. Aynı CDN IP’sini paylaşan siteler de bu rotayı kullanabilir. |
| **OpenVPN** | Arayüzden yüklenen `.ovpn` profili (ve isteğe bağlı kullanıcı adı/parola) ile bölünmüş modda seçili hedefleri, sistem genelinde tüm internet trafiğini `spodpi-ovpn` tüneli üzerinden yönlendirir. |
| **Arka plan çalışması** | Etkin profil arayüzden çıkıldığında sürer. İsteğe bağlı olarak sistem açılışında, masaüstü oturumu açılmadan başlar. |
| **İmzalı güncellemeler** | GitHub Releases üzerinden sürüm denetimi yapar. AppImage güncellemelerini Ed25519 ve SHA-256 ile doğrular. |

## Kurulum

Yayımlanan paketler **Linux x86_64** ve **glibc 2.39 veya üzeri** içindir. Spodpi systemd, D-Bus, polkit ve bir grafik kimlik doğrulama ajanı kullanır. Arayüz için GTK4 ve libadwaita, Zapret için nftables gerekir. Şifreli DNS için systemd-resolved, WireGuard için wireguard-tools gerekir.

[2.0.0 yayınındaki](https://github.com/xopess/spodpi/releases/tag/v2.0.0) uygun paketi indirin. Ardından [bir motor kurun](#motor-kurulumu).

### Debian ve Ubuntu

```sh
sudo apt install ./spodpi_2.0.0-1_amd64.deb
```

Paket arayüzü, daemon’u ve masaüstü girdisini kurar. Uygulama menüsünde **Spodpi** diye arayın. Daha eski glibc kullanan dağıtımlarda paketi hedef dağıtımda yeniden derleyin.

### Arch Linux, CachyOS ve diğer Arch tabanlı dağıtımlar

2.0.0 sürümünü Arch Linux, CachyOS ve EndeavourOS üzerinde kaynaktan kurmak için:

```sh
sudo pacman -Syu --needed base-devel git rust cmake gtk4 libadwaita iproute2 nftables polkit
git clone --branch v2.0.0 https://github.com/xopess/spodpi.git
cd spodpi
cargo build --locked --release --workspace
sudo sh packaging/install.sh install
```

Bu depodaki [PKGBUILD](packaging/arch/PKGBUILD) ile pacman’in takip ettiği bir paket de oluşturabilirsiniz. Tarifin bulunduğu kaynak dizininden, normal kullanıcıyla çalıştırın:

```sh
cd packaging/arch
makepkg -si
```

Spodpi daha önce kurulum betiğiyle kurulmuşsa pacman paketine geçmeden önce eski kurulumun kaynak dizininde `sudo sh packaging/install.sh uninstall` çalıştırın. Bu işlem kullanıcı ayarlarını ve kayıtlı profilleri korur.

[DPI motorları](#motor-kurulumu) ayrı kurulur. WireGuard veya OpenVPN kullanacaksanız sırasıyla `wireguard-tools` veya `openvpn` paketini yükleyin. DoH/DoT için [systemd-resolved koşullarına](#şifreli-dns-ve-wireguard) bakın.

Uygulama menüsünden **Spodpi**’yi açın. D-Bus servisi gerektiğinde başlatır. Arayüz daemon’a ulaşamıyorsa `sudo systemctl start spodpi-daemon.service` çalıştırın. Pacman paketiyle kurduysanız ve kayıtlı profilin sistem açılışında uygulanmasını istiyorsanız arayüzde açılış profilini kaydedip `sudo systemctl add-wants multi-user.target spodpi-boot.service` çalıştırın.

`yay -S spodpi` komutu [paket AUR’a gönderildikten](#aurda-yayımlama) sonra kullanılabilir.

### AppImage ve ayrı daemon

Aynı yayından `Spodpi-x86_64.AppImage` ve `spodpi-daemon-2.0.0-linux-x86_64.tar.gz` dosyalarını indirin. Daemon arşivini bir kez kurun.

```sh
tar -xzf spodpi-daemon-2.0.0-linux-x86_64.tar.gz
(
  cd spodpi-daemon-2.0.0-linux-x86_64
  sudo env SPODPI_RELEASE_DIR="$PWD/bin" sh packaging/install.sh daemon
)
chmod +x Spodpi-x86_64.AppImage
./Spodpi-x86_64.AppImage
```

FUSE kullanılamıyorsa `APPIMAGE_EXTRACT_AND_RUN=1 ./Spodpi-x86_64.AppImage` ile açın. AppImage yerel GTK4 ve libadwaita kitaplıklarını kullanır.

### Kaynaktan kurulum

| Dağıtım | Derleme bağımlılıkları |
| --- | --- |
| Debian/Ubuntu | `build-essential pkg-config cmake libgtk-4-dev libadwaita-1-dev` |
| Fedora | `gcc gcc-c++ pkgconf-pkg-config cmake gtk4-devel libadwaita-devel` |
| Arch/CachyOS | `base-devel pkgconf cmake gtk4 libadwaita` |

Rust 1.100.1 ile doğrulandı. Dağıtımınızın çalışma zamanı bağımlılıklarını da yükleyin.

```sh
git clone --branch v2.0.0 https://github.com/xopess/spodpi.git
cd spodpi
cargo build --locked --release --workspace
sudo sh packaging/install.sh install
```

### Motor kurulumu

Motorlar kendi yayınlarından edinilir. Zapret için `nfqws`, ByeDPI için `ciadpi` gerekir. Tek motorla başlayabilirsiniz. `nfqws` adaptörü Zapret’in ilk nesil komut satırını kullanır. x86_64 için sınanan sürümler [Zapret v72.13](https://github.com/bol-van/zapret/releases/tag/v72.13) ve [ByeDPI v0.17.3](https://github.com/hufrea/byedpi/releases/tag/v0.17.3).

1. Motora ait resmi Linux arşivini indirin ve yayıncının sağladığı SHA-256 ile doğrulayın. Zapret arşivinde Linux x86_64 ikilisi `zapret-v72.13/binaries/linux-x86_64/nfqws`, ByeDPI arşivinde `ciadpi-x86_64` adındadır.
2. Doğruladığınız ikiliyi `sudo install -m 0755 ./nfqws /usr/lib/spodpi/engines/nfqws` veya `sudo install -m 0755 ./ciadpi-x86_64 /usr/lib/spodpi/engines/ciadpi` ile kurun. Kaynak dosya yolunu çıkardığınız arşive göre düzenleyin.
3. Kurulu ikilinin özetini `sha256sum /usr/lib/spodpi/engines/nfqws` veya `sha256sum /usr/lib/spodpi/engines/ciadpi` ile alın. Sürümü ve özeti `sudoedit /etc/spodpi/engines.toml` ile yazın. [Motor yapılandırma örneği](packaging/engines.toml.example)

Daemon her motor başlangıcında dosyanın sahipliğini ve SHA-256 özetini denetler. Başka bir uygulama aynı NFQUEUE’yu kullanıyorsa tek bir ağ yöneticisi seçin.

## Kullanım

1. **Bölünmüş tünelleme** ekranında servisleri, kendi alan adlarınızı, IP/CIDR hedeflerinizi ve uygulamaları tek yerde seçin. Anahtar varsayılan olarak açıktır (**Bölünmüş Tünel**): servisler ve alan adları için doğrulanmış Zapret, uygulamalar için doğrulanmış ByeDPI gerekir; şifreli DNS ve VPN seçili hedeflerle sınırlı kalır. Boş bir seçimde DPI atlatma uygulanmaz. Anahtar kapalıyken (**Tüm Sistem**): tek başına DPI modunda Zapret sistem genelindeki TCP 80/443 HTTP/TLS bağlantılarına uygulanır; şifreli DNS etkinse tüm sistem DNS sorgularını, WireGuard veya OpenVPN etkinse tüm sistem trafiğini (varsa istisna/bypass alanları hariç) yönetir ve sistem VPN modunda gereksiz DPI motoru başlatılmaz. **Hibrit** modda seçili hibrit alanları VPN üzerinden, kalan seçili hedefler DPI üzerinden gider. Not: Şifreli DNS kapalıyken VPN yönlendirmesi yalnızca yapılandırılan alan adları ve `www.` alt alanlarının periyodik ön çözümlemesini kullanır (canlı DNS eşitlemesi yapılamaz); aynı CDN IP adresini paylaşan diğer siteler de IP tabanlı yönlendirme nedeniyle aynı rotayı paylaşabilir.
2. **ISS profili ve strateji** ekranında sağlayıcınızı seçin. **Otomatik strateji bul**, servisler veya alan adları üzerinden HTTPS erişimini aday stratejiler arasında karşılaştırır.
3. **Durum → Etkinleştir** ile profili başlatın ve gerekirse yönetici istemini onaylayın. Profil etkinken anahtarı değiştirdiğinizde yeni kapsam hemen uygulanır. Bölünmüş modda liste değişiklikleri için **Seçimleri uygula** düğmesini kullanın.
4. **Bölünmüş tünelleme → Uygulamalar** bölümünde SOCKS5 destekleyen uygulamanın tam yolunu ve proxy argümanlarını girin, uygulamayı seçin ve buradan başlatın. Chromium tabanlı istemciler için örnek argüman `--proxy-server={proxy}`. `socks5h` URL’si kabul eden istemcilerde `{proxy_dns}` kullanılabilir. Önceden açık süreçler yeni argümanları görmezden gelebilir. Profil yeniden uygulanınca proxy adresi değişirse uygulamayı buradan yeniden başlatın.
5. **Çıkış** arayüzü kapatır. Etkin profil arka planda sürer. Profili kapatmak için **Durdur**’a basın. **Ayarlar → Bilgisayar açıldığında Spodpi servisini başlat** seçeneği mevcut profili sistem açılışı için kaydeder.

### Şifreli DNS ve WireGuard

Alan bazlı DoH/DoT için sistem çözümlemesi systemd-resolved üzerinden geçmelidir. NetworkManager tarafından yazılan `resolv.conf` dosyası `127.0.0.53` kullanıyorsa bu düzen desteklenir. Yalnızca NetworkManager kullanılan veya `resolv.conf` doğrudan harici sunuculara giden sistemlerde **Sistem DNS’i** seçilebilir. İşletim sisteminin çözümleyicisini atlayan uygulamalar kendi DNS ayarlarını kullanabilir. **Önceki DNS ayarlarına dön** düğmesi Spodpi’nin geçici DNS bağlantısını kaldırır.

WireGuard sayfasında sağlayıcınızın tek eşli `.conf` dosyasını içe aktarın, seçili alanlar için WireGuard’ı açın ve ağ profilini başlatın. Spodpi istemci adreslerini, eş anahtarlarını, uç noktayı, `AllowedIPs`, MTU ve keepalive değerlerini kullanır. DNS ayarları Spodpi tarafından yönetilir. Betik yönergeleri reddedilir. İçe aktarılan profil kaldırıldığında varsa yönetici yapılandırması kullanılır.

Elle kurulum için sağlayıcınızdan aldığınız eş bilgilerini `/etc/spodpi/wireguard.toml` dosyasına kaydedin. İstemci özel anahtarı `/etc/spodpi/wireguard.key` konumunda root sahipliğinde ve `0600` izinli olmalıdır. Daemon sayısal endpoint IP’si, port ve istemci CIDR’lerini kullanır. [WireGuard yapılandırma örneği](packaging/wireguard.toml.example)

Grafik arayüzdeki kapsamlar nftables kullanır. Önceki profiller için Zapret’in iptables-nft yedek yolu, yönetici tarafından önceden hazırlanmış `spodpi-egress` ağ ad alanında çalışır. Bu kurulum ayrı yönlendirme, iki doğrulanmış motor ve daemon için `CAP_SYS_ADMIN` gerektirir. Bu yolda WireGuard’ı kapalı tutun. [iptables-nft örneği](packaging/iptables.toml.example)

## Güncelleme ve paket doğrulama

**Güncellemeler → Sürüm denetle** uygulamanın resmi GitHub kanalını sorgular. Varsayılan **Kararlı** kanal ön sürümleri atlar. **Beta** kanal ön sürümleri de görür. Otomatik denetim kapatılabilir. [Spodpi yayınları](https://github.com/xopess/spodpi/releases)

- Yazılabilir, kullanıcıya ait bir AppImage için uygulama Ed25519 imzası ve SHA-256 doğrulamasından sonra güncellemeyi uygular. Sağlık kontrolü başarısız olursa önceki AppImage geri yüklenir.
- Arch paketini AUR’dan kurduysanız `yay -Syu` ile güncelleyin. Yerel paket için yeni tarifle `makepkg -si` çalıştırın. Daemon çalışıyorsa güncelleme sonrası `sudo systemctl restart spodpi-daemon.service` çalıştırıp arayüzü yeniden açın.
- Debian paketi ve ayrı daemon yönetici tarafından güncellenir. Yeni `.deb` dosyasını `apt install ./yeni-paket.deb` ile veya yeni daemon arşivini ilgili kurulum adımıyla kurun.
- İmzalı profil katalogları yayımlandığında **İmzalı verileri güncelle** üzerinden yüklenebilir. Motor dosyaları kendi resmi kaynaklarından güncellenir.
- Kendi dağıtımınızı oluştururken [güncelleme yapılandırması örneği](packaging/updates.toml.example) ile depo ve güvenilen açık anahtar belirleyebilirsiniz.

Paketleri elle doğrulamak için `SHA256SUMS`, `SHA256SUMS.sig` ve depodaki [Ed25519 açık anahtarını](packaging/release-public-key.pem) indirin. Önce özet listesinin imzasını, ardından indirdiğiniz paketin özetini doğrulayın. Yalnızca bazı paketleri indirdiyseniz `--ignore-missing` kullanabilirsiniz.

```sh
openssl pkeyutl -verify -pubin -inkey release-public-key.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --check --ignore-missing SHA256SUMS
```

## Sorun giderme

| Belirti | Yapılacak kontrol |
| --- | --- |
| **Sistem servisine ulaşılamıyor** | `systemctl status spodpi-daemon.service` ve `journalctl -u spodpi-daemon.service -b` çıktılarına bakın. AppImage için daemon arşivinin ayrıca kurulu olduğunu doğrulayın. |
| **Yönetici istemi açılmıyor** | Spodpi’yi normal kullanıcı olarak grafik oturumunuzdan açın. Dağıtımınızda KDE veya GNOME polkit ajanının çalıştığını kontrol edin. |
| **Motor başlamıyor veya SHA-256 uyuşmuyor** | Motor yolu, root sahipliği ve `/etc/spodpi/engines.toml` içindeki özet birbiriyle eşleşmeli. Zapret’te aynı NFQUEUE’yu kullanan başka bir servis olup olmadığını kontrol edin. |
| **Discord Checking for Updates ekranında kalıyor** | `resolvectl query updates.discord.com` ve Spodpi günlüklerini kontrol edin. DNS yanıtı yanlış bir adrese gidiyorsa uygun bir systemd-resolved sisteminde **DNS → TLS üzerinden DNS → Quad9** seçip profili yeniden etkinleştirin. ByeDPI kullanıyorsanız Discord’u SOCKS ayarıyla başlatın. |
| **Site açılıyor ama sesli sohbet çalışmıyor** | HTTPS erişimi ile UDP ses erişimini ayrı sınayın. Ses akışının uygulamadan doğrudan mı yoksa tünel üzerinden mi çıktığını kontrol edin. [Discord ses ve UDP testi](qa/SAHA.md#discord-ses-ve-udp) |
| **Pencere kapandı ama profil açık** | Bu, arka plan çalışmasıdır. Uygulama menüsünden açıp **Durdur**’a basın. Acil durumda `sudo systemctl stop spodpi-daemon.service` Spodpi kaynaklarını temizler. |
| **AppImage açılmıyor** | `ldd --version` ile glibc sürümünü, GTK4/libadwaita kurulumunu ve FUSE desteğini kontrol edin. Güncelleme sonrası önceki dosya varsa aynı dizindeki gizli `.previous` dosyasında korunur. |

Sorun bildirirken dağıtım, Spodpi ve motor sürümünü, seçili DNS biçimini ve hatanın saatini ekleyin. Kaynak dizininden `sh qa/field.sh diagnose` yerel bilgileri maskelenmiş bir özet halinde toplar. [Saha rehberi](qa/SAHA.md)

## Kaldırma

Önce **Durdur**’a basın. Sistem açılışında başlatmayı etkinleştirdiyseniz ayarı kapatıp kaydedin ve arayüzden çıkın.

- Arch paketi için önce `sudo systemctl stop spodpi-daemon.service spodpi-boot.service`, ardından `sudo pacman -R spodpi` çalıştırın.
- Debian paketi için `sudo apt remove spodpi`.
- Betikle kurulan uygulama veya ayrı daemon için aynı kaynak ya da açılmış arşiv dizininden `sudo sh packaging/install.sh uninstall`.
- AppImage dosyasını dosya yöneticisinden kaldırabilirsiniz.

Kullanıcı ayarları `${XDG_CONFIG_HOME:-$HOME/.config}/spodpi`, yönetici ayarları `/etc/spodpi` ve daemon verileri `/var/lib/spodpi` altında saklanır.

## Geliştirme

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Paketleme giriş noktaları `cargo deb -p spodpi-gui --no-build --locked` ve [AppImage derleme betiğidir](packaging/appimage/build.sh). Tam ağ ve daemon testi için ayrı bir VM veya ağ ad alanı kullanın. [Saha testi ve imzalama adımları](qa/SAHA.md)

### AUR’da yayımlama

`yay`, Arch User Repository (AUR) paketlerini kuran bir istemcidir. Kaynaktan kararlı sürüm derleyen bu tarifin paket adı `spodpi`. Göndermeden önce [resmi paket deposunda](https://archlinux.org/packages/?q=spodpi) ve [AUR’da](https://aur.archlinux.org/packages?K=spodpi) adı kontrol edin. [AUR gönderim kuralları](https://wiki.archlinux.org/title/AUR_submission_guidelines)

1. [AUR hesabınıza](https://aur.archlinux.org/register) SSH **açık anahtarınızı** ekleyin. `ssh aur@aur.archlinux.org help` ile erişimi doğrulayın.
2. `packaging/arch` içinde `makepkg --verifysource` çalıştırın ve paketi temiz bir Arch ortamında derleyin. Arch `devtools` kullanıyorsanız `extra-x86_64-build` bu kontrolü temiz chroot’ta yapar.
3. AUR deposuna yalnızca paketleme dosyalarını gönderin. Aşağıdaki komutları Spodpi kaynak dizininde çalıştırın.

   ```sh
   git -c init.defaultBranch=master clone ssh://aur@aur.archlinux.org/spodpi.git ../spodpi-aur
   cp packaging/arch/PKGBUILD packaging/arch/pacman-managed-updates.patch ../spodpi-aur/
   cd ../spodpi-aur
   makepkg --printsrcinfo > .SRCINFO
   git add PKGBUILD .SRCINFO pacman-managed-updates.patch
   git commit -m "Add spodpi 2.0.0-1"
   git push -u origin master
   ```

Gönderimden sonra [AUR paket sayfasını](https://aur.archlinux.org/packages/spodpi) kontrol edin. Yeni sürümlerde `pkgver` değerini değiştirin ve `pkgrel=1` yapın. Aynı upstream sürümünde yalnızca paketleme değişirse `pkgrel` değerini artırın. Kaynak veya yama değiştiğinde `pacman-contrib` paketindeki `updpkgsums` ile SHA-256 özetlerini güncelleyin. Paketi yeniden sınayın ve `makepkg --printsrcinfo > .SRCINFO` çalıştırıp iki dosyayı da AUR’a gönderin.

## Lisans

Spodpi [MIT](LICENSE) lisansıyla dağıtılır. Rust bağımlılıklarının bildirimleri [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) dosyasındadır. Zapret ve ByeDPI kendi lisanslarıyla ayrı dağıtılır.
