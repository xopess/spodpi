# Spodpi saha testi

Bu belge **🧪 Sahada doğrulanmalı** vakaları için çalışma sırasını verir. Komutları Spodpi kaynak dizininden çalıştır. Her senaryoda gerçek çıktıyı, tarihi ve kullanılan motor sürümünü kaydet. Test sırasında kullandığın başka VPN ve proxy'leri sonuç tablosuna yaz.

## A07 · KDE polkit ve pencere kapanışı

Daemon hazırken KDE Wayland terminalinden `./target/release/spodpi-gui` çalıştır. **Etkinleştir** düğmesini üç kez ayrı ayrı sınamak için önce **İptal**, sonra bir yanlış parola, son olarak yerel KDE istemine doğru parolayı gir. İptal ve yanlış parola profilin kapalı kalmasıyla, doğru parola GUI’de **Etkin** durumuyla sonuçlanmalı. Yanlış parola denemesinden sonra istem yeniden deneme istiyorsa istemi kapat. Başarılı açılıştan sonra pencereyi başlık çubuğundan kapat. Tepsi simgesinden yeniden aç ve profilin hâlâ etkin olduğunu kontrol et. Sonunda **Durdur** ve `sh qa/field.sh status` ile profilin kapandığını doğrula. Hata varsa `journalctl -u polkit -u spodpi-daemon --since '5 minutes ago' --no-pager` ve maskelenmiş Spodpi teşhisini al. Sonuç şablonuna her denemeyi ayrı satır olarak yaz.

İnternetin normal çalışmasını uygulama açıkken, pencereyi kapattıktan sonra ve **Çıkış** sonrasında ayrı ayrı ölç. `sh qa/field.sh https PENCERE_ONCESI example.com` komutunu çalıştır. Tepsi simgesi görünüyorsa başlık çubuğundaki **×** işaretine basıp `sh qa/field.sh https PENCERE_SONRASI example.com` çalıştır. Tepsiden açtığında önceki profil durumunu görmelisin. Ardından **Çıkış**’a bas ve `sh qa/field.sh https CIKIS_SONRASI example.com` ile `sh qa/field.sh status` çalıştır. Kontrol bağlantısında `http=200`, `verify=0`, `curl_exit=0` beklenir. KDE uygulama menüsünden tekrar **Spodpi**’yi aç. Profil hâlâ **Etkin** olmalı. **Durdur** sonrasında `sh qa/field.sh status` ve `resolvectl status` ile profil kurallarının kalktığını ve başlangıçtaki DNS düzenine dönüldüğünü doğrula.

## B01 · Yedek, motor ve ilk etkinleştirme

```sh
sh qa/field.sh backup "$PWD/ag-oncesi-$(date +%Y%m%d-%H%M%S)"
sh qa/field.sh status
```

Yedek özel izinli bir dizinde `resolv.conf` bağlantısını ve içeriğini, DNS yöneticilerinin görünümünü, nftables kurallarını ve IPv4/IPv6 policy kurallarını saklar. Ağ değişikliği yapan adımlardan sonra GUI'de **Durdur**, sonra pencereyi kapat ve gerekirse `sh qa/field.sh disarm` çalıştır. `sudo nft list ruleset`, `resolvectl status` ve `ip rule show` ile yedekleri karşılaştır. Yedekler gözden geçirme ve gerekirse yalnızca ilgili yönetici değişikliğini geri alma içindir.

Motor için upstream sürüm varlığını kontrol et. Yayın doğrulaması varsa yayıncının sağladığı bağımsız özet veya imzayı kontrol et. Kaynaktan derlemek için aşağıdaki sabitlenmiş etiketleri kullanabilirsin. Derleyici ve geliştirme kitaplıklarının adları dağıtıma göre değişir. Zapret'in kılavuzundaki `libnetfilter_queue` ve ilişkili bağımlılıkları kur. [Zapret v72.13](https://github.com/bol-van/zapret/releases/tag/v72.13) · [ByeDPI v0.17.3](https://github.com/hufrea/byedpi/releases/tag/v0.17.3)

```sh
git clone --depth 1 --branch v72.13 https://github.com/bol-van/zapret.git motor-zapret
test "$(git -C motor-zapret rev-parse refs/tags/v72.13)" = 87e058624c72863db53bdaf7fb6f16576dddb6ab
make -C motor-zapret/nfq
git clone --depth 1 --branch v0.17.3 https://github.com/hufrea/byedpi.git motor-byedpi
test "$(git -C motor-byedpi rev-parse refs/tags/v0.17.3)" = 7efde1b1296eaaa187b70e951894dde17527489c
make -C motor-byedpi
sha256sum motor-zapret/nfq/nfqws motor-byedpi/ciadpi
```

Seçtiğin motorları yerleştir. Önceden motor veya sabitleme varsa önce kendine ait yedek dizine kopyala ve eski dosya modlarını kaydet. Bu adımın sonunda `engines.toml` içindeki özetler kurulu ikililerin özetleriyle eşleşmeli.

```sh
sudo install -d -m 0755 /etc/spodpi /usr/lib/spodpi/engines
sudo install -m 0755 motor-zapret/nfq/nfqws /usr/lib/spodpi/engines/nfqws
sudo install -m 0755 motor-byedpi/ciadpi /usr/lib/spodpi/engines/ciadpi
sha256sum /usr/lib/spodpi/engines/nfqws /usr/lib/spodpi/engines/ciadpi
sudoedit /etc/spodpi/engines.toml
```

[TOML örneğini](../packaging/engines.toml.example) kullan. Her kurulan ikili için sürümü ve 64 haneli özeti yaz. **Bölünmüş tünelleme** ekranında servis seçerek Zapret’i veya yalnız uygulama seçerek ByeDPI’yi sınayabilirsin. Ardından **Durum → Etkinleştir**’e bas. Başarı ölçütü durumun **Etkin** olması ve günlükte motor hatası bulunmaması. Doğrulama hatasında durum etkinleşmemeli. Geri almak için durdur, önceki motor ve TOML dosyasını yedekten geri koy veya bu test için yeni eklediğin dosyaları kaldır.

## B02 · Hedef bağlantısı, alan kapsamı ve uygulama

1. GUI kapalıyken `sh qa/field.sh https KAPALI discord.com www.roblox.com example.com` çalıştır. Etkinleştirip aynı komutu `ACIK` etiketiyle tekrarla. Çıktı HTTP, TCP bağlantı süresi, TLS süresi, sertifika doğrulama kodu ve curl çıkış kodunu içerir. Hedefte doğrulanmış TLS/HTTP yanıtı, kontrol alanında ise tutarlı erişim beklenir. Ölçümü üç tur tekrarla. CDN veya sunucu kaynaklı HTTP hatalarını, bağlantı zaman aşımı ve TLS hatalarından ayrı kaydet. Geri alma **Durdur** ve kontrol ölçümünü tekrarlamaktır.
2. İki farklı adres seç ve ilk terminalde `sh qa/field.sh observe "$hedef_ip" "$kontrol_ip"` çalıştır. İkinci terminalde aynı alanlara sırayla `curl -qI --noproxy '*' --resolve "discord.com:443:$hedef_ip" https://discord.com/` ve `curl -qI --noproxy '*' --resolve "example.com:443:$kontrol_ip" https://example.com/` gönder. IPv6 adresini `--resolve` girdisinde köşeli ayraçla sar. Enter ile sayaçları oku. İki akışta paket görülmeli. WireGuard kapalıyken iki işaretli sayaç da sıfır kalmalı. NFQUEUE ilk paketleri alanı ayırt etmek için inceleyebilir. Kapsamı yorumlarken kontrol TLS ölçümlerini, hostlist içeriğini ve sayaçları birlikte kullan. Gözlem aracı çıkarken kendi tablosunu kaldırır. Araç zorla öldürülürse sadece gözlem tablosu için `sudo nft delete table inet spodpi_field` kullan.
3. **Bölünmüş tünelleme** ekranında uygulama seçip profili etkinleştir veya **Seçimleri uygula**’ya bas. Durum ekranındaki SOCKS portunu `sh qa/field.sh socks "$socks_port" discord.com` ile sına. Launcher'a Chromium uyumlu istemci yolu ve ayrı satırlarda `--proxy-server={proxy}` ile geçici profil için `--user-data-dir=/tmp/spodpi-chromium-test` gir. Launcher'dan açılan istemcide hedefi dene ve ayrı, proxiesiz süreçte kontrol ölçümü yap. SOCKS istekleri yerel porta ulaşmalı. Gerekirse `ss -tnp` çıktısındaki yerel portu eşleştir. Geri almak için başlatılan uygulamayı ve Spodpi profilini kapat.
4. Profil etkinken **Bölünmüş tünelleme** anahtarını kapat. **Durum** ekranında **DPI kapsamı · Sistem geneli** görünmeli ve sistem genelindeki TCP 80/443 HTTP/TLS bağlantıları Zapret kapsamına girmeli. Anahtarı yeniden açtığında **Bölünmüş tünelleme** kapsamı ve önceden seçtiğin liste geri gelmeli.

## B03 · Şifreli DNS ve WireGuard

### Discord ses ve UDP

Discord’u SOCKS denemesinde Spodpi uygulama launcher’ından, Zapret denemesinde normal şekilde başlat. Bir ses kanalına katılıp iki yönlü sesi en az 30 saniye sınarken aynı kullanıcıyla `ss -uapn` çalıştır. Kanal öncesi ve kanal içi çıktıyı karşılaştır. Bilinen ses uç noktasını fiziksel arayüzde `sudo timeout 20 tcpdump -ni "$arayuz" "udp and host $ses_ip"` ile izle. SOCKS motorunun yerel UDP oturumu ile uygulamanın doğrudan UDP akışını ayrı kaydet. Başarı ölçütü sesin iki yönde çalışması ve gözlenen yolun soket sahibinden doğrulanmasıdır. Web veya HTTPS başarısı ses testi yerine geçmez.

İstemci UDP'yi proxyye vermiyorsa UDP destekli bir istemciyle veya sağlayıcından aldığın WireGuard eşiyle yeniden dene. WireGuard için ses uç noktasının seçili hedeflere gerçekten girip girmediğini rota ve aktarım sayaçlarından kontrol et. Uç nokta seçili alan adlarıyla eşleşmiyorsa bunu deneme sonucuna yaz. Başarısızlıkta ses kanalının bağlantı durumu, zaman damgası ve maskelenmiş teşhis çıktısı yeterlidir. Ham IP ve paket dökümlerini yerelde tut.

**DoH/DoT.** Fiziksel ağ arayüzünü `ip route show default` veya `ip -6 route show default` ile seç. İlk terminalde aşağıdaki yakalamayı başlat. GUI’de eşleşen sağlayıcı ve modu seç. İkinci terminalde `resolvectl query --cache=no --type=A discord.com` çalıştır. Kullanılan systemd sürümü `--cache=no` seçeneğini tanımıyorsa seçilmiş ve senin kontrolündeki bir alanın önbelleksiz yeni alt alanını sorgula. Sonraki ölçümde DoT seç.

```sh
sunucu=9.9.9.9  # Quad9. Cloudflare için 1.1.1.1.
port=443        # DoH. DoT için 853.
sudo timeout 25 tcpdump -ni "$arayuz" -l -s 512 "port 53 or (host $sunucu and tcp port $port)"
```

Başarı ölçütü sorgunun başarıyla dönmesi, seçili şifreli uçla trafik görülmesi ve hedef sorgunun fiziksel arayüzde port 53 üzerinde görünmemesidir. Yerel stub ve seçili olmayan alanların trafiğini ayrı kaydet. Sorgu zaman aşımına uğrarsa port 53 gözlemini ve sağlayıcının TCP/TLS yanıtını kaydet. **Önceki DNS ayarlarına dön** ardından `resolvectl status` ile `spodpi-dns` bağlantısının kalktığını ve yedekteki DNS durumunun geri geldiğini doğrula. [systemd-resolved D-Bus arayüzü](https://freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)

**WireGuard.** VPN sağlayıcının müşteri panelinden Linux için manuel WireGuard yapılandırması indir veya kendi sunucunun yöneticisinden bu cihaz için bir eş iste. Sunucunun istemci açık anahtarını ve atanmış istemci CIDR’lerini tanıması gerekir. Yapılandırmadaki `[Interface] Address` değerlerini `address_v4` ve `address_v6`, `[Peer] PublicKey` değerini `public_key`, `[Peer] Endpoint` değerini `endpoint` olarak [WireGuard örneğine](../packaging/wireguard.toml.example) aktar. Endpoint bir alan adıysa `getent ahosts "$uc_alan_adi"` ile sağlayıcının desteklediği IP’yi bul. IPv6 endpoint biçimi `[IPv6]:port` şeklindedir. `PresharedKey` gerektiren profiller için sağlayıcıdan bu alanı gerektirmeyen bir eş iste. Önce mevcut dosyaları özel izinli bir dizine yedekle. `[Interface] PrivateKey` değerini root sahipliğinde `0600` modlu `/etc/spodpi/wireguard.key` dosyasına yalnızca yerelde kaydet.

```sh
sudo stat -c '%U:%G %a %n' /etc/spodpi/wireguard.toml /etc/spodpi/wireguard.key
```

Anahtar için `root:root 600` beklenir. DNS sızıntısı ölçümü de yapılacaksa şifreli DNS’i seç. Etkinleştir, hedefe HTTPS isteği gönder ve aşağıdakileri çalıştır. IPv6 hedefte `ip -6 route get` kullan.

```sh
sudo wg show spodpi-wg latest-handshakes
sudo wg show spodpi-wg transfer
ip -4 rule show
ip -4 route show table 42147
ip route get "$hedef_ip" mark 0x00200000
ip route get "$kontrol_ip"
```

Son el sıkışma zamanı sıfırdan büyük ve güncel olmalı. Hedef işaretli sorguda `dev spodpi-wg`, kontrol sorgusunda fiziksel arayüz görünmeli. **B02 gözlem tablosu** hedef işaretli sayacında paket, kontrol işaretli sayacında sıfır paket göstermeli. Ayrı CDN IP'leri seç. Fiziksel arayüzde test DNS kaydını DoH/DoT adımındaki ölçütle karşılaştır. Hata veya bitişte GUI'den durdur ve `sh qa/field.sh status` ile Spodpi kurallarının kalktığını doğrula. [WireGuard yönlendirme belgeleri](https://www.wireguard.com/netns/)

El sıkışma zamanı `0` kalırsa `sh qa/field.sh diagnose`, işaretli ve işaretsiz `ip route get` sonuçları, el sıkışma zamanı ve aktarım baytlarını kaydet. `wg showconf` ve özel anahtarı paylaşma. Test sonunda yedeklediğin WireGuard ayar ve anahtar dosyalarını geri koy.

## B04 · Yaşam döngüsü

Yeniden başlatmadan önce `systemctl show spodpi-daemon.service -p FragmentPath --value` çalıştır. Yol `/run/systemd/system/` altındaysa geçici test birimi yeniden başlatmada silinir. Kalıcı açılış davranışını kurulu servis birimiyle sına.

| Senaryo | Komut veya eylem | Beklenen çıktı ve geri alma |
|---|---|---|
| Yeniden başlatma | **Ayarlar** ekranındaki sistem açılışı seçeneğini ve `sh qa/field.sh https BOOT_ONCESI discord.com example.com` çıktısını kaydet. Açık işlerini kaydet ve `systemctl reboot` çalıştır. İlk kontrolde Spodpi’yi açmadan `journalctl -b -u spodpi-boot -u spodpi-daemon --no-pager`, `sh qa/field.sh status` ve `sh qa/field.sh https BOOT_SONRASI discord.com example.com` çalıştır. | Otomatik başlatma açıksa helper ve daemon günlükleri, arayüz açılmadan önce kaydedilen profilin etkinleştiğini göstermeli. Seçenek kapalıysa açılış birimi atlanmalı ve profil kapalı kalmalı. Kontrol sitesi her iki durumda da çalışmalı. |
| Uyku ve uyanma | Etkin profilde `sh qa/field.sh https UYKU_ONCESI discord.com example.com`, ardından `systemctl suspend` çalıştır. Uyandıktan sonra `sh qa/field.sh https UYKU_SONRASI discord.com example.com` ve `sh qa/field.sh status` çalıştır. | Profil açık kalmalı, her alan uyku öncesindeki doğrulanmış TLS/HTTP davranışına dönmeli. Başarısızsa uyanış zamanını, toparlanma süresini, `resolvectl status` ve `sh qa/field.sh diagnose` çıktısını kaydet. Elle durdurup tekrar başlatman gerekirse sonucu ayrıca yaz. |
| Wi-Fi ↔ Ethernet | `nmcli device status` ve `ip route show default` ile başlangıcı kaydet. KDE ağ menüsünden Wi-Fi’ye bağlan ve Ethernet’i çıkar. `ip route show default` ile yolu doğrula ve `sh qa/field.sh https WIFI discord.com example.com` çalıştır. Ethernet’i tak, yolu tekrar doğrula ve `sh qa/field.sh https ETHERNET discord.com example.com` çalıştır. | Varsayılan rota gerçekten iki arayüz arasında değişmeli ve kontrol alanı her iki yönde geçişten sonra çalışmalı. Hedef, DNS ve varsa tüneli iki yönde de kaydet. Sorunda `nmcli device status`, `ip route show default`, `resolvectl status` ve maskelenmiş Spodpi teşhisini al. Başlangıç bağlantısına dönüp profili durdur. |
| Daemon'a SIGKILL | Yedek aldıktan ve kontrol isteğini hazırladıktan sonra `sudo systemctl kill --kill-whom=main -s SIGKILL spodpi-daemon.service`. Ardından `journalctl -u spodpi-daemon -n 20 --no-pager` ve `sh qa/field.sh status`. | systemd yeni PID ile servisi açar, eski uygulama tablosu kalkar ve kontrol isteği yeniden başarılı olur. GUI profili yeniden etkinleştirebilir. Testi bitirmek için GUI'yi kapat ve `field.sh disarm` kullan. |
| Kaldırma | Otomatik başlatmayı kapat, GUI'yi kapat, `sudo apt purge spodpi` veya `sudo sh packaging/install.sh uninstall` çalıştır. `systemctl show -p LoadState spodpi-daemon.service` ve `sudo nft list tables`. | Birim `not-found`, Spodpi'nin tabloları ve paket servis dosyaları yok. Yönetici motorları, anahtarları, profil geçmişi ve sistem hesabı ayrı saklanabilir. Geri dönüş aynı güvenilir paketi yeniden kurmaktır. |

## B05 · GitHub test sürümleri ve rollback

Bu denemeyi ayrı bir kaynak kopyasında ve kullanıcıya ait ayrı AppImage dizininde yap. Güncelleme istemcisi anonim GitHub Releases okur. Test deposu yayımları indirilebilir olmalı. Özel imza anahtarını test deposunun dışında oluştur ve orada sakla. [GitHub CLI release create](https://cli.github.com/manual/gh_release_create) · [OpenSSL Ed25519 imzalama](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)

```sh
umask 077
spodpi_release_lab=$(mktemp -d)
openssl genpkey -algorithm ED25519 -out "$spodpi_release_lab/test-ed25519.pem"
openssl pkey -in "$spodpi_release_lab/test-ed25519.pem" -pubout -outform DER |
  tail -c 32 | od -An -v -tx1 | tr -d ' \n'
```

`gh auth status` ile kullanılan hesabı kontrol et. Oturum yoksa `gh auth login --hostname github.com --web` çalıştır. Kendi hesabında test deposu oluştur, örneğin `gh repo create SAHİP/spodpi-yayin-testi --public --add-readme`. Bu depodaki yayın dosyaları herkese açık olacaktır. Depoyu ve 64 haneli açık anahtarı `/etc/spodpi/updates.toml` örneğine göre yapılandır. Önceki ayarı yedekle. Çalışan AppImage'ı ayrı bir kullanıcı klasörüne kopyala ve özetini kaydet.

1. Ayrı kaynak kopyasındaki workspace sürümünü `0.1.1` yap. `cargo build --locked --release --workspace` yeniden çalışmadan önce gerekirse `cargo check --workspace` ile değişen workspace sürümünü Cargo.lock'a yaz. README'deki AppImage oluşturma adımını çalıştır.
2. İmzalama betiğini boş bir yayın klasöründe çalıştır. `gh release create v0.1.1` komutuna test deposunu ve üretilen üç dosyayı ver.

```sh
sh /mutlak/yol/Spodpi/qa/sign-release.sh "$spodpi_release_lab/test-ed25519.pem" \
  0.1.1 x86_64 /mutlak/yol/Spodpi-x86_64.AppImage
gh release create v0.1.1 appimage-x86_64.json appimage-x86_64.json.sig \
  /mutlak/yol/Spodpi-x86_64.AppImage --repo SAHİP/spodpi-yayin-testi --notes "Spodpi QA"
gh release view v0.1.1 --repo SAHİP/spodpi-yayin-testi --json tagName,assets
```

3. Çalışan `0.1.0` AppImage'da **Sürüm denetle** ve **Şimdi güncelle**. GUI'yi kapatıp kopyayı yeniden aç. Bildirilen sürüm ve dosya özeti yayımlanan `0.1.1` ile eşleşmeli. `sha256sum` ile önceki çalışan dosyanın özetini kaydet.
4. Boş ikinci yayın klasöründe aynı **0.1.1 ikilisini** manifestte **0.1.2** olarak imzala ve test deposuna `v0.1.2` etiketiyle yayımla. Bu dosyanın imzası ve özeti geçecek, GTK sağlık çıktısındaki sürüm beklenen değerden farklı olacak. Güncellemeyi onayla. Beklenen GUI sonucu sağlık/IPC kontrol hatasıdır. Geçerli AppImage'ın SHA-256 değeri adım 3'teki çalışan özetle birebir eşleşmeli.
5. Çıkarken eski güncelleme ayarını geri koy. Test yayınlarını ve açık test deposunu hesabından kaldır. İmza anahtarı yerel test dizinindeki özel dosyadır. Katalog denemesi için `catalog.json` ve ham Ed25519 imzalı `catalog.json.sig` yayımla. GUI'de doğrulanmış yeni kataloğu yükle, geri al, aynı sürümü yeniden dene. Sürüm koruması yeniden yüklemeyi reddetmeli.

`gh release view` çıktısında beklenen etiket ve üç varlık görünmeli. Hata halinde komutun çıkış kodunu, etiket ve varlık adlarını, `sha256sum` değerlerini ve GUI güncelleme hatasını kaydet. Token, yerel özel anahtar ve ham yetkilendirme çıktısını paylaşma.

## B06 · ISS stratejileri

ISS adını seç, **Otomatik strateji bul** çalıştır, günlüğü ve kaydedilen seçimi not et. Aynı ağda, aynı alanlar ve aynı DNS ayarıyla adayları karşılaştır. Her aday için B02 komutunu birkaç kez tekrarla. Curl `time_appconnect` bağlantı başlangıcından TLS tamamlanana kadar geçen süredir. Salt TLS farkı için `time_appconnect - time_connect` kaydet.

| Tarih | ISS | Bağlantı | Motor/strateji | DNS | Başarılı HTTPS / toplam | Ortanca TLS farkı | Sonuç |
|---|---|---|---|---|---|---|---|
|  |  | Wi-Fi/Ethernet | Temel |  |  |  |  |
|  |  |  | Bölme |  |  |  |  |
|  |  |  | Sıra değiştirme |  |  |  |  |

Başarı ölçütü tekrarlanabilir HTTPS iyileşmesidir. Hiçbiri temel ölçümü iyileştirmezse önceki strateji korunmalı. Önceki duruma dönmek için önceki seçimi tekrar seç ve profili yeniden etkinleştir.

## B07 · Paylaşılabilir teşhis

```sh
sh qa/field.sh diagnose > spodpi-teshis.txt
```

Dosya sürüm, çekirdek, servis durumu, DNS servislerinin durumu ve son Spodpi günlüklerinden yerel bir özet içerir. IP, MAC, alan/hostname, kullanıcı ve anahtar biçimleri maskelenir. Dosyayı paylaşmadan önce gözle kontrol et. Yedek dizinlerini, ham paket yakalamalarını ve WireGuard yapılandırmasını ayrı tut.

### Gerçek motorla 30–60 dakika soak

Önce B01’deki yedeği al ve doğrulanmış nfqws ile Zapret profilini etkinleştir. GUI tepside durabilir. Test boyunca ağ geçişi veya uyku uygulayacaksan o adımları ayrı bir B04 koşusu olarak kaydet. Aşağıdaki komutu GUI’yi çalıştıran kullanıcıyla, `sudo` yetkilendirmesi zaten yapılmış bir terminalde çalıştır. Yükseltilmiş salt okunur örnekler için `sudo -n` erişimi kullanılır.

```sh
sudo -v
nfqws_sha=$(sha256sum /usr/lib/spodpi/engines/nfqws | cut -d ' ' -f1)
sh qa/soak.sh 45 "$PWD/soak-$(date +%Y%m%d-%H%M%S)" "$nfqws_sha" discord.com example.com
```

Betik çalışan nfqws dosyasının özetini ve NFQUEUE 42147’yi doğrular. Her dakika daemon ve motor PID’lerini, RSS, açık dosya tanıtıcıları ve iki HTTPS ölçümünü kaydeder. Başarı için aynı süreçler ve kuyruk süre boyunca açık kalmalı, her alanın ölçümlerinin en az %95’i doğrulanmış HTTPS yanıtı vermeli. `kaynak.tsv` dosyasında ısınma süresinden sonra sürekli kaynak artışı olup olmadığını ayrıca incele. Hedef ilk ölçümde çalışmıyorsa sonucu açıkça kaydet ve uzun testi erişimi doğrulanmış bir seçili alanla tekrarla.

Başarısızlıkta `sonuc.txt`, `kaynak.tsv`, `https.log`, `curl-hatalari.log` ve varsa `teshis.txt` dosyasını gözden geçir. Test sonunda GUI’de **Durdur** ve `sh qa/field.sh status` ile Spodpi tablosunun kalktığını ve B01 ağ yedeğiyle eşleşmeyi doğrula.

### Sonuç şablonu

| Tarih/saat | Vaka ve koşul | ISS / arayüz / motor ve sürüm | Gözlenen çıktı | Başarı ölçütü | Durum | Teşhis ve geri alma kanıtı |
| --- | --- | --- | --- | --- | --- | --- |
|  | B04 uyku veya ağ geçişi |  | Uyku öncesi/sonrası veya Wi-Fi/Ethernet rota ve HTTPS |  |  |  |
|  | B03 WireGuard |  | El sıkışma zamanı, aktarım, hedef/kontrol rotası |  |  |  |
|  | B05 GitHub |  | Etiket, üç varlık, yükseltme ve rollback SHA-256 |  |  |  |
|  | A11 soak |  | Dakika, hedef ve kontrol başarı/toplam, RSS/FD eğilimi |  |  |  |
