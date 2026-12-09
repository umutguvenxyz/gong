# gong

[![CI](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml/badge.svg)](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml)

**Bug bounty ve izinli pentest için JavaScript keşif aracı.** `gong` hedeflerini gezer, JavaScript
dosyalarını (source map'ler dahil) indirir ve içlerinden saldırı yüzeyini çıkarır — düşük gürültüyle ve
scope dışı hiçbir hosta istek atmadan.

> 🇬🇧 English: [README.md](README.md)

| Ne | Örnek |
|---|---|
| **Secret / token** | AWS, Google, GitHub, Slack, Stripe anahtarları, JWT, private key; `isim: "değer"` atamaları isim **ve** değerle seviyelendirilir |
| **Endpoint** | API yolları, göreli yollar, scope içi mutlak URL'ler, WebSocket; AST gerçek istekleri (`fetch`, `axios`, `xhr.open` …) işaretler |
| **Bulut servisleri** | Firebase, S3, Azure Blob, GCS … (scope dışı olsa da) |
| **Hassas dosya referansları** | `.env`, `backup.zip`, `.sql`, `.pem`, `.git/config` … (istenirse doğrulanır) |
| **Source map** | başlık / yorum / gömülü / tahmin; orijinal kaynaklar aynı analizden geçer |

Çıktı: insan için metin (`sonuc.txt`) + makine için JSON (`sonuc.json`).

> Sadece izinli olduğun hedeflerde (bug bounty scope'u / kendi sistemlerin) kullan.

## Kurulum

```sh
go install github.com/umutguvenxyz/gong/cmd/gong@latest
```

Tek binary; `katana`, `curl`, `jq`, `python3` gerekmez (katana kütüphane olarak kullanılır). `-w` için
`gau` ya da `waybackurls` varsa onlar, yoksa yerleşik Wayback Machine istemcisi kullanılır.

## Kullanım

```sh
gong hedef.com
gong domains.txt -w -l -o sonuc.txt
subfinder -d hedef.com | gong
DEPTH=5 KTIME=5m gong domains.txt -l
VERIFY=1 gong hedef.com           # hassas dosya referanslarını kontrol et (HEAD + Range 0-2047)
gong -h                           # tüm bayraklar ve ayarlar
```

Bash sürümünün **tüm env değişkenleri aynı adla ve aynı anlamla** çalışır. `+...` varsayılana ekler, `""`
(bash'te `${X-v}` olan değişkenlerde) kuralı kapatır, diğer değerler yerine geçer. `BEAUTIFY` kabul edilir ve
yok sayılır. Yeni: `RATE` (crawl + indirme için saniyede istek), `AST`, `AST_MAX`. Uzun bayraklar:
`--output --log --verbose --quiet --passive --noise --verify --keep-js --no-json --map-guess --no-ast --depth --rate`.
Her env değişkeni `gong -h`'de listelenir (eksik olursa test kırılır).

## Rapor

Metin biçimi **bash sürümüyle aynıdır** (bölüm 1-5, `[seviye][tur]`, `<= url`, `===== host =====`,
`[url]  (+N URL: …)`, `[ws]`, `[zayif]`, `#   [katlandi] …`, `(+N kaynak)`, `[N dosya]`). Bilinçli tek ek:
AST'nin `request` bağlamlı endpoint'leri bloğun **en üstünde** `[istek]` etiketiyle yazılır.

JSON: `tool, version, started, finished, args, targets, summary{…}, findings[]`; bulgu alanları
`type, category, level, value, domain, sources[{url,hash,via,map_source?}], noise?, weak?, context?, verify?, map?`.
Özet sayıları metin raporla birebir aynıdır (test edilir) ve `GURULTU`'dan bağımsızdır.

## Değişmez ilkeler

1. **Doğru bulguyu asla kaybetme.** Şüpheli olan silinmez, aşağı itilir: metinde gizli, JSON'da `"noise": "<kural>"`; `--noise` ile metinde de görünür.
2. **Kurallar siteye özel olamaz** (standart formatlar, bilinen altyapı, yaygın kütüphaneler).
3. **Bilinen formatlı secret'lar (`[yuksek]`) gürültü kuralına girmez** (tek istisna: gövdesi olmayan PEM başlığı).
4. **Secret kökü taşıyan isimlere ve sıcak segmentli yollara gürültü kuralı uygulanmaz.**
5. **Scope disiplini:** scope dışı hosta hiçbir zaman istek atılmaz; yönlendirmeler elle izlenir; `--verify` varsayılan kapalı.
6. **Testler internete çıkmaz;** fixture'larda gerçek hedef verisi yok.

## Mimari ve AST

Paket yapısı, boru hattı, AST bağlam tablosu, gürültü kuralı adları ve bağımlılık gerekçeleri için
[README.md](README.md#design). Özet:

- `internal/noise`: tüm gürültü kuralları; her kural ayrı, adlandırılmış, belgelenmiş fonksiyon, tabloya kayıtlı.
- AST (`github.com/tdewolff/parse/v2/js`, saf Go, cgo yok) bash regex çıkarıcısının **üstüne** eklenen bir
  katmandır: regex her zaman çalışır, AST bağlam (`request` / `import` / `event`) ve birleşik yollar
  (`"/api/" + v + "/users"` → `/api/${v}/users`) ekler. Bozuk JS / JSON / çok büyük dosyada sonuç kaybolmaz.
- Secret'lar her zaman ham dosyada taranır.

## Bash sürümünden bilinçli farklar

- AST katmanı (`context`, `[istek]`, birleşik yollar). `AST=0` ile çıktı bash ile aynıdır.
- Pasif (arşiv) URL'leri istekten önce scope kontrolünden geçer; canlılık kontrolü yerleşik (httpx gerekmez).
- Çıktı deterministiktir (işçi bitiş sırasına bağlı değil).
- Sayılar `GURULTU`'dan tamamen bağımsızdır.
- Yeni secret etiketi `dosya-yolu`: sıradan isme atanmış sorgulu dosya yolu (`php: "get_data.php?id=1"`)
  endpoint'tir, secret değil; bash bunu `[supheli]` gösteriyordu. Silinmez, JSON'da `noise` ile kalır.
- JSON `sources` sadece bulguyu gerçekten içeren içeriklerin URL'lerini listeler; `version` alanı eklendi.

## Testler

```sh
go test ./...
go test -race ./...
GONG_BASH=/yol/bulur go test ./internal/runner -run Equivalence -v   # bash ⇔ Go eşdeğerlik
GONG_PERF=1 GONG_BASH=/yol/bulur go test ./internal/runner -run Performance -v
```

Bash `tests/run.sh` vakalarının hepsi Go table-driven testlerine birebir taşındı; korpus (drop sızıntısı 0,
keep kaybı 0); `httptest` ile uçtan uca senaryolar; aynı fixture sitesinde bash ⇔ Go eşdeğerlik testi
(`AST=0`'da bulgu kümesi ve özet birebir aynı).

## Performans

80 dosya / 14.3 MB sentetik korpus, Apple M1: bash **10.1 sn**, Go **1.8 sn** (AST açık ya da kapalı) —
iki sürüm aynı özeti ve bulgu kümesini üretir.

## Lisans

MIT — [LICENSE](LICENSE).
