# gong

[![CI](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml/badge.svg)](https://github.com/umutguvenxyz/gong/actions/workflows/ci.yml)

**Bug bounty ve izinli pentest için JavaScript keşif aracı.** `gong` hedeflerini gezer, JavaScript
dosyalarını (source map'ler dahil) indirir ve içlerinden saldırı yüzeyini çıkarır — düşük gürültüyle ve
scope dışı hiçbir hosta istek atmadan.

> 🇬🇧 English: [README.md](README.md)

| Ne | Örnek |
|---|---|
| **Secret / token** | ~50 bilinen format (AWS, Azure, Google, GitHub/GitLab, Slack, Stripe, OpenAI/Anthropic, SendGrid, Twilio, npm, şifreli bağlantı dizesi, JWT, PEM/PGP …); base64'lü (`atob(…)`, `Basic …`) ve parçalı (`"AK"+"IA…"`) anahtarlar; `isim: "değer"` atamaları isim **ve** değerle seviyelendirilir, servis adıyla etiketlenir (`algoliaAdminKey` → `[algolia]`) |
| **Endpoint** | API yolları, göreli yollar, scope içi mutlak URL'ler, WebSocket; AST gerçek istekleri (`fetch`, `axios`, `xhr.open`, `new Request`, `location.href = …` …) işaretler ve sabitleri çözer (`BASE + "/users"`) |
| **Rota** | React / Vue / Angular rota tablolarından ve Next.js build manifest'inden uygulama sayfaları (`[rota]`) |
| **GraphQL** | query / mutation / subscription adları (metin ve derlenmiş `graphql-tag` biçimi) |
| **Bulut servisleri** | Firebase, S3, Azure Blob, GCS … (scope dışı olsa da) |
| **Hassas dosya referansları** | `.env`, `backup.zip`, `.sql`, `.pem`, `.git/config` … (istenirse doğrulanır) |
| **Source map** | başlık / yorum / gömülü / tahmin; orijinal kaynaklar aynı analizden geçer |
| **Inline script** | gezilen sayfalardaki `<script>` blokları ve gömülü JSON (`__NEXT_DATA__`, `window.__CONFIG__` …) — ek istek yok |

Çıktı: insan için metin (`sonuc.txt`) + makine için JSON (`sonuc.json`) + istenirse SARIF (`sonuc.sarif`).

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
DEPTH=3 KTIME=10m gong domains.txt -l   # daha derin / uzun (varsayılan: DEPTH=2, KTIME=2m)
KTIME=0 gong hedef.com                  # süre sınırı yok
gong hedef.com/assets/app.js            # tek JS dosyası: crawl yok, sadece onu tara
VERIFY=1 gong hedef.com           # hassas dosya referanslarını kontrol et (HEAD + Range 0-2047)
gong hedef.com --diff dunku.json  # önceki taramada olmayan bulguları [yeni] diye işaretle
gong hedef.com --sarif            # sonuc.sarif de yaz (GitHub code scanning / CI)
gong -h                           # tüm bayraklar ve ayarlar
```

Bash sürümünün **tüm env değişkenleri aynı adla ve aynı anlamla** çalışır. `+...` varsayılana ekler, `""`
(bash'te `${X-v}` olan değişkenlerde) kuralı kapatır, diğer değerler yerine geçer. `BEAUTIFY` kabul edilir ve
yok sayılır. Yeni: `RATE` (crawl + indirme için saniyede istek), `AST`, `AST_MAX`, `INLINE`, `SARIF`, `DIFF`,
`IGNORE_FILE`. Uzun bayraklar: `--output --log --verbose --quiet --passive --noise --verify --keep-js --no-json
--map-guess --no-ast --no-inline --sarif --diff F --ignore F --depth --rate`. Her env değişkeni `gong -h`'de listelenir.

### `.gongignore`

Bilinen yanlış pozitifleri siler değil **susturur**: eşleşen bulgu `gongignore` gürültü etiketi alır (metinde
gizli, `--noise` ile görünür, JSON'da durur). Varsayılan dosya `./.gongignore`; `--ignore F` / `IGNORE_FILE=F`
ile değişir, `IGNORE_FILE=""` kapatır. Satır başına bir kural, `#` yorum:

```
^/static/                         # her tür: değere Go regex'i
endpoint: ^/assets/
secret: AKIAIOSFODNN7EXAMPLE      # sadece secret
secret/atama: ^recaptcha          # sadece "atama" kategorisindeki secret
```

Türler: `secret endpoint websocket cloud sensitive_file graphql`. Susturulan hassas dosyalar doğrulanmaz.

## Rapor

Metin biçimi **bash sürümüyle aynıdır** (bölüm 1-5, `[seviye][tur]`, `<= url`, `===== host =====`,
`[url]  (+N URL: …)`, `[ws]`, `[zayif]`, `#   [katlandi] …`, `(+N kaynak)`, `[N dosya]`). Ekler:

- AST'nin `request` bağlamlı endpoint'leri bloğun **en üstünde** `[istek]`, ardından rotalar `[rota]` etiketiyle.
- Bölüm 6: GraphQL operasyonları.
- Inline script'ler sayfalarının altında: `[https://hedef.com/login (inline)]`; JSON kaynağında `"via": "inline"`
  ve `#inline-N` (sayfanın N. bloğu).
- `--diff` ile yeni bulgular `[yeni]` önekiyle; başlıkta kaç tane olduğu yazar.

JSON: `tool, version, started, finished, args, targets, summary{…}, findings[]`; bulgu alanları
`type, category, level, value, domain, sources[{url,hash,via,map_source?}], noise?, weak?, context?, verify?, map?, new?`.
`type`: `secret endpoint websocket graphql cloud sensitive_file source_map`; `context`: `request route import event`;
`via`: `katana passive map inline direct`. Özette `inline_scripts`, `graphql` ve (`--diff` ile) `new` alanları var.
Özet sayıları metin raporla birebir aynıdır ve `GURULTU`'dan bağımsızdır.

## Değişmez ilkeler

1. **Doğru bulguyu asla kaybetme.** Şüpheli olan silinmez, aşağı itilir: metinde gizli, JSON'da `"noise": "<kural>"`; `--noise` ile metinde de görünür.
2. **Kurallar siteye özel olamaz** (standart formatlar, bilinen altyapı, yaygın kütüphaneler).
3. **Bilinen formatlı secret'lar (`[yuksek]`) gürültü kuralına girmez** (tek istisna: gövdesi olmayan PEM başlığı).
4. **Secret kökü taşıyan isimlere ve sıcak segmentli yollara gürültü kuralı uygulanmaz.**
5. **Scope disiplini:** scope dışı hosta hiçbir zaman istek atılmaz; yönlendirmeler elle izlenir; `--verify` varsayılan kapalı.
   Inline script'ler crawler'ın zaten indirdiği sayfalardan alınır (yeni istek yok), sadece scope içi sayfalardan.

## Mimari ve AST

Paket yapısı, boru hattı, AST bağlam tablosu, gürültü kuralı adları ve bağımlılık gerekçeleri için
[README.md](README.md#design). Özet:

- `internal/noise`: tüm gürültü kuralları; her kural ayrı, adlandırılmış, belgelenmiş fonksiyon, tabloya kayıtlı.
- AST (`github.com/tdewolff/parse/v2/js`, saf Go, cgo yok) bash regex çıkarıcısının **üstüne** eklenen bir
  katmandır: regex her zaman çalışır, AST bağlam (`request` / `route` / `import` / `event`), birleşik yollar
  (`"/api/" + v + "/users"` → `/api/${v}/users`) ve sabit takibi (`const BASE = "/api"; fetch(BASE + "/users")` →
  `/api/users`; sadece bir kez tanımlanıp hiç değişmeyen değişkenler, kapsam doğru) ekler. Bozuk JS / JSON / çok
  büyük dosyada sonuç kaybolmaz.
- Secret'lar her zaman ham dosyada taranır; AST ayrıca parçalı birleştirmeleri (`"AK" + "IA…"`, `[…].join("")`) tarar.
- Yeni gürültü etiketleri: `next-ic` (manifest'teki Next.js `/_app`, `/_error`), `gongignore` (kullanıcı kuralı).

## Bash sürümünden bilinçli farklar

- AST katmanı (`context`, `[istek]`, `[rota]`, birleşik yollar, sabitler).
- Daha fazla tespit: 9 yerine ~50 bilinen secret formatı, base64 / Basic auth çözme, servis etiketli atamalar,
  GraphQL (bölüm 6), Next.js rotaları, inline script'ler. `AST=0` ile endpoint'ler bash ile aynıdır; secret'lardaki
  fark sadece eklemeler (yeni formatlar, çözülen değerler) ve adında servis geçen atamaların kategorisidir
  (`[atama]` yerine `[stripe]`, seviye aynı).
- Yeni çıktılar: SARIF, `--diff`, `.gongignore`.
- Yolu `.js` / `.mjs` / `.cjs` ile biten hedef (`hedef.com/assets/app.js`) crawl edilmez, doğrudan indirilip
  analiz edilir (`"via": "direct"`, vendor filtresi uygulanmaz); listede diğer hedeflerle karışık verilebilir.
- Daha güvenli crawl varsayılanları: `DEPTH=2` (bash: 3) ve hedef başına `KTIME=2m` (bash: sınırsız). Derinlik 3 +
  JS taraması büyük / SPA sitelerde binlerce istek demek; eski davranış için `DEPTH=3 KTIME=0`.
- Pasif (arşiv) URL'leri istekten önce scope kontrolünden geçer; canlılık kontrolü yerleşik (httpx gerekmez).
- Çıktı deterministiktir (işçi bitiş sırasına bağlı değil).
- Sayılar `GURULTU`'dan tamamen bağımsızdır.
- Yeni secret etiketi `dosya-yolu`: sıradan isme atanmış sorgulu dosya yolu (`php: "get_data.php?id=1"`)
  endpoint'tir, secret değil; bash bunu `[supheli]` gösteriyordu. Silinmez, JSON'da `noise` ile kalır.
- JSON `sources` sadece bulguyu gerçekten içeren içeriklerin URL'lerini listeler; `version` alanı eklendi.

## Performans

80 dosya / 14.3 MB sentetik korpus, Apple M1: bash **10.4 sn**, Go **1.8 sn** (`AST=0`) / **1.9 sn** (`AST=1`).
`SECRET_RE` üst düzey `|`'lerden bölünür: sabit önekli dallar (`AKIA`, `ghp_`, `sk-ant-` …) `bytes.Index` ile
bulunup sadece orada denenir, öneksizler tek küçük regex olarak çalışır; birleştirme `grep -o` anlamını birebir
korur. ~50 format böylece ilk sürümdeki 9 dallı tek regex'ten bile hızlı taranır.

## Lisans

MIT — [LICENSE](LICENSE).
