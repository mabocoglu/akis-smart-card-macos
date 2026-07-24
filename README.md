# AKIS Smart Card for macOS

AKIS Smart Card, AKIS akilli kartlarini macOS'in yerlesik akilli kart altyapisina baglayan acik kaynakli bir Apple CryptoTokenKit surucusudur. Karttaki sertifikalar macOS uygulamalarina sunulur; Cisco Secure Client ile sertifika tabanli VPN kimlik dogrulamasini destekler.

## Hakkinda Ekrani

![AKIS Smart Card Hakkinda penceresi](screenshots/2026-07-25_01-13-43.png)

## Ozellikler

- Apple CryptoTokenKit (`com.apple.ctk-tokens`) uzantisi ile yerel macOS entegrasyonu.
- AKIS kartindaki sertifika ve genel kart bilgilerinin goruntulenmesi.
- Kart PIN'inin macOS guvenlik istemi ile alinmasi; PIN depolanmaz.
- Ozel anahtarin karttan disari cikmadan imza islemlerinde kullanilmasi.
- Cisco Secure Client'ta istemci sertifikasi ile VPN baglantisi.
- Safari ve CryptoTokenKit kullanan diger macOS uygulamalariyla sertifika tabanli kimlik dogrulama.
- AKIS PKCS#11 kutuphanesinin imzali uygulama uzantisina gomulmesi.
- Kart takma/cikarma algilama, token seri numarasi ve sertifika ozetlerinin arayuzde gosterilmesi.

## Nasil Calisir?

```text
AKIS karti
    |
PC/SC smart-card okuyucu
    |
AKIS PKCS#11 kutuphanesi (libakisp11.dylib)
    |
AKIS Smart Card CryptoTokenKit uzantisi
    |
macOS Keychain / Cisco Secure Client / Safari
```

Uzanti, AKIS'in PKCS#11 modulunu kullanarak karttan sertifikalari okur ve macOS CryptoTokenKit API'sine sunar. Cisco Secure Client sertifikayi secip karttan imza istediginde macOS PIN istemini gosterir; imza kartta uretilir.

## Cisco Secure Client ile VPN

VPN profili istemci sertifikasi ile kimlik dogrulamayi desteklemelidir.

1. AKIS kartini okuyucuya takin.
2. AKIS Smart Card'in kart durumunu `Kart hazir` olarak gosterdigini kontrol edin.
3. Cisco Secure Client'ta VPN profiline baglanin.
4. Cisco AKIS sertifikasini sectiginde macOS kart PIN'ini ister.
5. Dogru PIN sonrasinda imza kartta uretilir ve VPN kimlik dogrulamasi tamamlanir.

PIN uygulama tarafinda saklanmaz. Ozel anahtar da karttan disari aktarilmaz.

## Sistem Gereksinimleri

- macOS 11 veya sonrasi.
- AKIS akilli kart.
- macOS tarafindan taninan bir smart-card okuyucu.
- Okuyucu yerel CCID destegi sunmuyorsa ureticisinin macOS surucusu.
- VPN kullanimi icin Cisco Secure Client ve sertifika tabanli kimlik dogrulamayi destekleyen bir VPN profili.

Son kullanici icin OpenSC, Xcode veya ayri bir CryptoTokenKit surucusu gerekmez. AKIS PKCS#11 kutuphanesi, uygulamanin imzali uzantisinda paketlenir; bu nedenle uygulama kurulduktan sonra `libakisp11.dylib` dosyasinin ayrica `/usr/local/lib` altina kurulmasi gerekmez.

## Kurulum ve Dogrulama

1. Imzali `AKISTokenApp.app` paketini `/Applications` altina koyun.
2. Uygulamayi bir kez acin.
3. AKIS kartini takin veya cikarip yeniden takin.
4. Uygulamada `Kart hazir` durumunu ve sertifika bilgisini kontrol edin.

Terminalden token kaydini kontrol etmek icin:

```bash
security list-smartcards
pluginkit -m -v -p com.apple.ctk-tokens
```

AKIS uzantisinin gunlukleri icin:

```bash
/usr/bin/log show --last 10m --style compact \
  --predicate 'subsystem == "com.mabocoglu.akis.token"'
```

## Gelistirme

Bu proje XcodeGen ile uretilir. Derleme asamasinda AKIS PKCS#11 modulu `/usr/local/lib/libakisp11.dylib` yolunda bulunmalidir; derleme bu dosyayi uygulama uzantisina kopyalar ve imzalar.

Gerekenler:

- Xcode
- XcodeGen
- Gecerli bir Apple Development imzalama kimligi
- AKIS PKCS#11 kutuphanesi (`libakisp11.dylib`)

Yerel derleme:

```bash
DEVELOPMENT_TEAM="YOUR_TEAM_ID" \
CODE_SIGN_IDENTITY="Apple Development: Your Name (TEAM_SUFFIX)" \
zsh build-local.sh
```

`build-local.sh`, projeyi uretir, uygulamayi derler, imzayi dogrular ve CryptoTokenKit uzantisini PlugInKit ile kaydeder.

## Kaynak Deposu

GitHub deposu yalnizca kaynak kodu, imzasiz uygulama simgeleri, dokumantasyon ve kart verisi icermeyen ekran goruntulerini icermelidir. `.gitignore` su ogeleri disarida birakir:

- Imzali `.app` ve `.appex` paketleri.
- AKIS PKCS#11 ikili kutuphanesi ve diger derleme ciktlari.
- Apple sertifikalari, provisioning dosyalari ve anahtarlar.
- Kisiye veya karta ait yerel gunlukler ve ekran goruntuleri.
- Xcode kullanici verileri.

## Proje Yapisi

- `AKISTokenApp/`: Kart durumunu gosteren macOS uygulamasi ve Hakkinda penceresi.
- `AKISTokenExtension/`: Apple CryptoTokenKit token uzantisi.
- `AKISTokenExtension/PKCS11Bridge.m`: AKIS PKCS#11 modulunun Objective-C koprusu.
- `project.yml`: XcodeGen proje tanimi ve imzali kutuphane paketleme ayarlari.
- `screenshots/`: Kart verisi icermeyen uygulama ekran goruntuleri.

## Hakkinda

Gelistrici: **Abdulhamit Maboçoğlu**

Bu proje bagimsiz bir calismadir. Apple, Cisco Secure Client ve AKIS/TUBITAK adlari ilgili sahiplerinin ticari markalari olabilir; bu proje bu kuruluslar tarafindan resmi olarak desteklendigi veya onaylandigi anlamina gelmez.

## Lisans

Bu projenin kaynak kodu [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`) altinda lisanslanmistir.

AKIS PKCS#11 kutuphanesi (`libakisp11.dylib`) bu projenin kaynak kodunun parcasi degildir. Kutuphanenin dagitimi ve kullanimi, ilgili saglayicinin lisans kosullarina tabidir.
