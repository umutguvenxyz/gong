package config

import (
	"fmt"
	"strings"
)

// Version surum dizgesi (derlemede -ldflags ile ezilebilir).
var Version = "0.1.0-dev"

const usageHead = `gong — domainleri tara, JS topla, endpoint / secret / bulut / hassas dosya / source map
       bulgularini hangi domain / URL'den geldigiyle birlikte dosyaya yaz.

Kullanim:  gong <hedef|dosya|->... [-o sonuc.txt] [-l] [-v] [-q] [-w] [-h]
  hedef            dogrudan domain / URL (orn: gong hedef.com app.hedef.com)
  dosya            her satirda bir hedef olan liste (orn: gong domains.txt)
  -                hedefleri stdin'den oku (orn: cat liste | gong -)
                   hedef ve dosya karisik, birden fazla verilebilir; arguman yoksa ve
                   stdin bir pipe ise hedefler oradan okunur (subfinder ... | gong)
  -o, --output F   sonuc dosyasi (varsayilan: gong_<tarih>.txt)
  -l, --log        log dosyasi da yaz: sonuc dosyasinin yanina <ad>.log
  -v, --verbose    ayrintili: crawler'in gezdigi HER URL'yi de goster
  -q, --quiet      sessiz: terminalde sadece adim basliklari ve ozet
  -w, --passive    pasif kaynaklar: arsivden (gau / waybackurls / yerlesik Wayback) de JS topla
      --noise      GURULTU=1 ile ayni      --verify   VERIFY=1 ile ayni
      --keep-js    KEEP_JS=1 ile ayni      --no-json  JSON=0 ile ayni
      --map-guess  MAP_GUESS=1 ile ayni    --no-ast   AST=0 ile ayni
      --no-inline  INLINE=0 ile ayni       --sarif    SARIF=1 ile ayni
      --diff F     DIFF=F (onceki JSON)    --ignore F IGNORE_FILE=F
      --depth N    DEPTH=N                 --rate N   RATE=N
      --version    surumu yaz
  -h, --help       bu yardimi goster

NOT: Sadece izinli oldugun (bug bounty scope'u / kendi sistemlerin) hedeflerde kullan.
     Scope disi hosta HICBIR zaman istek atilmaz (yonlendirmeler elle izlenir).

Ayarlar (env; bayraklar env'in ustune yazar). "+..." = varsayilana ekle, "" = kapat (ilgili
ayarlarda), aksi halde yerine gecer:`

const usageTail = `
Rapor: 1) secret  2) endpoint ([ws] WebSocket, [istek] AST: fetch/axios/xhr argumani,
       [rota] uygulama sayfasi)  3) bulut  4) hassas dosya referanslari  5) source map
       6) GraphQL operasyonlari
JSON:  <ad>.json (tool, started, finished, args, targets, summary, findings[]); ozet sayilari
       metin raporla aynidir. Gurultu sayilan bulgular JSON'da "noise": "<kural>" ile kalir.

Ornekler:
  gong hedef.com
  gong domains.txt -w -l -o sonuc.txt
  subfinder -d hedef.com | gong
  DEPTH=3 KTIME=10m gong domains.txt -l   # daha derin / uzun crawl
  KTIME=0 gong hedef.com                  # sure siniri yok
  gong hedef.com/assets/app.js            # tek JS dosyasi: crawl yok, sadece onu tara
  KEEP_JS=1 gong domains.txt -q
  gong hedef.com --diff dunku.json --sarif`

// Usage -h ciktisi: tum env degiskenleri Vars tablosundan gelir.
func Usage() string {
	var b strings.Builder
	b.WriteString("\n" + usageHead + "\n")
	group := ""
	for _, v := range Vars {
		if v.Group != group {
			group = v.Group
			fmt.Fprintf(&b, "  [%s]\n", group)
		}
		def := v.Default
		if def == "" {
			def = `""`
		}
		fmt.Fprintf(&b, "    %s=%s\n        %s\n", v.Name, def, v.Help)
	}
	b.WriteString(usageTail + "\n\n")
	return b.String()
}
