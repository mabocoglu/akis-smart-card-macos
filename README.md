# macOS için AKIS Smart Card

AKIS Smart Card, AKIS akıllı kartlarını macOS'in yerleşik akıllı kart altyapısına bağlayan açık kaynaklı bir Apple CryptoTokenKit sürücüsüdür. Karttaki sertifikaları macOS uygulamalarına sunar ve Cisco Secure Client ile sertifika tabanlı VPN kimlik doğrulamasını destekler.

## Ekran Görüntüleri

### Kart Bilgileri

![AKIS Smart Card kart bilgileri](screenshots/2026-07-25_01-13-04.png)

### Sürücü Hazır

![AKIS Smart Card token sürücüsü hazır durumu](screenshots/2026-07-25_01-13-26.png)

### Paketlenmiş PKCS#11 Kütüphanesi

![AKIS Smart Card paketlenmiş PKCS#11 kütüphanesi](screenshots/2026-07-25_01-13-35.png)

### Hakkında

![AKIS Smart Card Hakkında penceresi](screenshots/2026-07-25_01-13-43.png)

### Cisco Secure Client PIN İstemi

![Cisco Secure Client kart PIN istemi](screenshots/pin_ekrani.png)

## Özellikler

- Apple CryptoTokenKit (`com.apple.ctk-tokens`) uzantısı ile yerel macOS entegrasyonu.
- AKIS kartındaki sertifika ve genel kart bilgilerinin görüntülenmesi.
- Kart PIN'inin macOS güvenlik istemiyle alınması; PIN depolanmaz.
- Özel anahtarın karttan dışarı çıkmadan imza işlemlerinde kullanılması.
- Cisco Secure Client'ta istemci sertifikası ile VPN bağlantısı.
- Safari ve CryptoTokenKit kullanan diğer macOS uygulamalarıyla sertifika tabanlı kimlik doğrulama.
- AKIS PKCS#11 kütüphanesinin imzalı uygulama uzantısına gömülmesi.
- Kart takma/çıkarma algılama, token seri numarası ve sertifika özetlerinin arayüzde gösterilmesi.

## Nasıl Çalışır?

```text
AKIS kartı
    |
PC/SC smart-card okuyucu
    |
AKIS PKCS#11 kütüphanesi (libakisp11.dylib)
    |
AKIS Smart Card CryptoTokenKit uzantısı
    |
macOS Keychain / Cisco Secure Client / Safari
```

Uzantı, AKIS'in PKCS#11 modülünü kullanarak karttan sertifikaları okur ve macOS CryptoTokenKit API'sine sunar. Cisco Secure Client sertifikayı seçip karttan imza istediğinde macOS PIN istemini gösterir; imza kartta üretilir.

## Cisco Secure Client ile VPN

VPN profili istemci sertifikası ile kimlik doğrulamayı desteklemelidir.

1. AKIS kartını okuyucuya takın.
2. AKIS Smart Card'ın kart durumunu `Kart hazır` olarak gösterdiğini kontrol edin.
3. Cisco Secure Client'ta VPN profiline bağlanın.
4. Cisco AKIS sertifikasını seçtiğinde macOS kart PIN'ini ister.
5. Doğru PIN sonrasında imza kartta üretilir ve VPN kimlik doğrulaması tamamlanır.

PIN uygulama tarafında saklanmaz. Özel anahtar da karttan dışarı aktarılmaz.

## Sistem Gereksinimleri

- macOS 11 veya sonrası.
- AKIS akıllı kartı.
- macOS tarafından tanınan bir smart-card okuyucu.
- Okuyucu yerel CCID desteği sunmuyorsa üreticisinin macOS sürücüsü.
- VPN kullanımı için Cisco Secure Client ve sertifika tabanlı kimlik doğrulamayı destekleyen bir VPN profili.

Son kullanıcı için OpenSC, Xcode veya ayrı bir CryptoTokenKit sürücüsü gerekmez. AKIS PKCS#11 kütüphanesi, uygulamanın imzalı uzantısında paketlenir; bu nedenle uygulama kurulduktan sonra `libakisp11.dylib` dosyasının ayrıca `/usr/local/lib` altına kurulması gerekmez.

## Kurulum ve Doğrulama

1. İmzalı `AKIS Smart Card.app` paketini `/Applications` altına koyun.
2. Uygulamayı bir kez açın.
3. AKIS kartını takın veya çıkarıp yeniden takın.
4. Uygulamada `Kart hazır` durumunu ve sertifika bilgisini kontrol edin.

Terminalden token kaydını kontrol etmek için:

```bash
security list-smartcards
pluginkit -m -v -p com.apple.ctk-tokens
```

## Kaldırma

CryptoTokenKit uzantısı macOS'un `ctkd` işlemi içinde çalışır. Bu nedenle uygulamayı doğrudan Çöp Kutusu'na taşımaya çalışmak, uzantı kullanımda olduğu sürece engellenebilir.

1. Cisco Secure Client bağlantısını kesin ve AKIS kartını çıkarın.
2. Terminalde aşağıdaki komutları çalıştırın:

```bash
pluginkit -r "/Applications/AKIS Smart Card.app/Contents/PlugIns/AKISToken.appex"
killall -u "$UID" ctkd
```

3. `AKIS Smart Card.app` uygulamasını `/Applications` klasöründen Çöp Kutusu'na taşıyın.
4. Eski yerel derlemelerde uygulama adı `AKISTokenApp.app` ise ilk komuttaki uygulama yolunu buna göre değiştirin.
5. Uygulama hâlâ silinemiyorsa macOS oturumunu kapatıp yeniden açın ve tekrar deneyin.

Bu işlem yalnız mevcut kullanıcı için AKIS CryptoTokenKit uzantısının kaydını kaldırır. Yönetici parolası veya `sudo` gerekmez.

AKIS uzantısının günlükleri için:

```bash
/usr/bin/log show --last 10m --style compact \
  --predicate 'subsystem == "com.mabocoglu.akis.token"'
```

## Geliştirme

Bu proje XcodeGen ile üretilir. Derleme aşamasında AKIS PKCS#11 modülü `/usr/local/lib/libakisp11.dylib` yolunda bulunmalıdır; derleme bu dosyayı uygulama uzantısına kopyalar ve imzalar.

Gerekenler:

- Xcode
- XcodeGen
- Geçerli bir Apple Development imzalama kimliği
- AKIS PKCS#11 kütüphanesi (`libakisp11.dylib`)

Yerel derleme:

```bash
DEVELOPMENT_TEAM="YOUR_TEAM_ID" \
CODE_SIGN_IDENTITY="Apple Development: Your Name (TEAM_SUFFIX)" \
zsh build-local.sh
```

`build-local.sh`, projeyi üretir, uygulamayı derler, imzayı doğrular ve CryptoTokenKit uzantısını PlugInKit ile kaydeder.

## Kaynak Deposu

GitHub deposu yalnızca kaynak kodu, imzasız uygulama simgeleri, dokümantasyon ve paylaşılması onaylanmış ekran görüntülerini içermelidir. `.gitignore` şu öğeleri dışarıda bırakır:

- İmzalı `.app` ve `.appex` paketleri.
- AKIS PKCS#11 ikili kütüphanesi ve diğer derleme çıktıları.
- Apple sertifikaları, provisioning dosyaları ve anahtarlar.
- Paylaşılması onaylanmamış kişisel veya karta ait yerel günlükler ve ekran görüntüleri.
- Xcode kullanıcı verileri.

## Proje Yapısı

- `AKISTokenApp/`: Kart durumunu gösteren macOS uygulaması ve Hakkında penceresi.
- `AKISTokenExtension/`: Apple CryptoTokenKit token uzantısı.
- `AKISTokenExtension/PKCS11Bridge.m`: AKIS PKCS#11 modülünün Objective-C köprüsü.
- `project.yml`: XcodeGen proje tanımı ve imzalı kütüphane paketleme ayarları.
- `screenshots/`: Paylaşılması onaylanmış uygulama ekran görüntüleri.

## Hakkında

Geliştirici: **Abdulhamit Maboçoğlu**

Bu proje bağımsız bir çalışmadır. Apple, Cisco Secure Client ve AKIS/TÜBİTAK adları ilgili sahiplerinin ticari markaları olabilir; bu proje bu kuruluşlar tarafından resmî olarak desteklendiği veya onaylandığı anlamına gelmez.

## Lisans

Bu projenin kaynak kodu [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`) altında lisanslanmıştır.

AKIS PKCS#11 kütüphanesi (`libakisp11.dylib`) bu projenin kaynak kodunun parçası değildir. Kütüphanenin dağıtımı ve kullanımı, ilgili sağlayıcının lisans koşullarına tabidir.
