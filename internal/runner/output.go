package runner

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/report"
)

// dateStr `date` ciktisi (C locale): "Mon Dec  8 14:33:00 +03 2026".
func dateStr(t time.Time) string { return t.Format("Mon Jan _2 15:04:05 MST 2006") }

// isoDate ISO-8601, +03:00 bicimli ofset.
func isoDate(t time.Time) string { return t.Format("2006-01-02T15:04:05-07:00") }

func (s *scan) writeReports() error {
	c, lg := s.c, s.lg
	b := report.Build(&report.Input{
		Rows: s.rows, Results: s.results, Scope: s.sc, Maps: s.maps,
		VerifyOn: c.Verify, Verify: s.verify,
		Gurultu: c.Gurultu, KatlaEsik: c.KatlaEsik, KatlaOrnek: c.KatlaOrnek,
	})
	for _, l := range b.Log {
		lg.logOnly(l)
	}
	if err := s.writeText(b); err != nil {
		return fail("sonuc dosyasi yazilamadi: " + s.paths.txt)
	}
	if c.KeepJS {
		if err := s.keepJS(); err != nil {
			lg.say("    [!] JS dosyalari kaydedilemedi: " + err.Error())
		} else {
			lg.say(fmt.Sprintf("    [i] JS dosyalari: %s (map.tsv: hash <TAB> URL <TAB> kaynak; source map'ler: maps/)", s.paths.jsDir))
		}
	}
	cn := b.Counts
	dur := lg.elapsed()
	jsonTxt := ""
	if c.JSON {
		doc := &report.Document{
			Tool: "gong", Version: config.Version, Started: isoDate(s.started), Finished: isoDate(s.o.Now()),
			Args: c.ArgString, Targets: s.hosts, Findings: b.Findings,
			Summary: report.Summary{
				Crawled: s.nCrawl, JSFound: s.nQueue, JSDownloaded: s.nOK, JSUnique: s.nUniq,
				Errors: s.nErr, Skipped: s.nAtla, Endpoints: cn.API, WebSockets: cn.WS,
				Secrets: report.SecretsSummary{High: cn.High, Medium: cn.Medium, Suspicious: cn.Suspicious},
				Cloud:   cn.Cloud, SensitiveFiles: cn.Sensitive, SourceMaps: cn.Maps,
				EndpointsFolded: cn.Folded, Noise: cn.Noise, DurationS: dur,
			},
		}
		if err := writeFile(s.paths.json, func(w *bufio.Writer) error { return report.WriteJSON(w, doc) }); err != nil {
			lg.say("    [!] JSON rapor yazilamadi: " + s.paths.json)
		} else {
			jsonTxt = " | json: " + s.paths.json
		}
	}
	logTxt := ""
	if s.paths.log != "" {
		logTxt = " | log: " + s.paths.log
	}
	ws, fold, nz := "", "", ""
	if cn.WS != 0 {
		ws = fmt.Sprintf(" (%d websocket)", cn.WS)
	}
	if cn.Folded != 0 {
		fold = fmt.Sprintf(" | %d endpoint tekrar/katlandi", cn.Folded)
	}
	if cn.Noise != 0 {
		if c.Gurultu {
			nz = fmt.Sprintf(" | %d gurultu [gurultu:] etiketli", cn.Noise)
		} else {
			nz = fmt.Sprintf(" | %d gurultu gizlendi (GURULTU=1 ile goster; JSON'da var)", cn.Noise)
		}
	}
	lg.say(fmt.Sprintf("%s [+] Bitti (toplam %ds). %d JS dosyasinda: %d olasi secret (yuksek:%d orta:%d supheli:%d), %d api yolu%s, %d bulut URL, %d hassas dosya referansi, %d source map (%d kaynak dosya)%s%s -> %s%s%s",
		lg.ts(), dur, cn.Hit, cn.Secrets(), cn.High, cn.Medium, cn.Suspicious, cn.API, ws, cn.Cloud, cn.Sensitive,
		cn.Maps, cn.MapSources, fold, nz, s.paths.txt, jsonTxt, logTxt))
	return nil
}

func writeFile(path string, fn func(w *bufio.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 256*1024)
	if err := fn(w); err != nil {
		f.Close()
		return err
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (s *scan) writeText(b *report.Built) error {
	c := s.c
	return writeFile(s.paths.txt, func(w *bufio.Writer) error {
		p := func(l string) { w.WriteString(l + "\n") }
		p("# gong — " + dateStr(s.o.Now()))
		p("# hedef listesi: " + s.desc + " | komut: gong " + c.ArgString)
		p("")
		p("## 1) OLASI SECRET / TOKEN  (once bunlara bak; false-positive olabilir, dogrula)")
		p("#    [yuksek] bilinen format (AKIA, AIza, ghp_, JWT, PEM..) | [orta] secret adi + guclu deger")
		p("#    [supheli] secret adi + zayif deger YA DA siradan ad + guclu deger")
		if len(b.Secrets) == 0 {
			p("  (bulunamadi)")
		}
		for _, l := range b.Secrets {
			p(l)
		}
		p("")
		p("## 2) API YOLLARI / ENDPOINTLER  (domain bazli)")
		p("#    [ws] = WebSocket adresi (ws:// / wss://) | [istek] = AST: fetch / axios / xhr.open / WebSocket argumani (kesin istek)")
		w.WriteString(b.Endpoints)
		p("")
		p("## 3) BULUT SERVISLERI  (scope disi ama ilginc: firebase, s3, azure blob, api gateway... erisimi/izni elle kontrol et)")
		p("#    [hassas:<grup>] = bulut adresindeki hassas dosya referansi (bkz. bolum 4)")
		if len(b.Cloud) == 0 {
			p("  (bulunamadi)")
		}
		for _, l := range b.Cloud {
			p(l)
		}
		p("")
		if c.Verify {
			p("## 4) HASSAS DOSYA REFERANSLARI  (JS icinde gecen; VERIFY=1 ile kontrol edildi)")
			p("#    [referans] sadece JS'te gecer / 2xx degil / HTML (soft-404) | [erisilebilir] 2xx, HTML degil | [dogrulandi] icerik imzasi tuttu")
		} else {
			p("## 4) HASSAS DOSYA REFERANSLARI  (JS icinde gecen; dosyanin varligi DOGRULANMADI)")
		}
		p("#    gruplar: env db arsiv yedek anahtar log repo config meta dokuman dokuman-ad (yolsuz ad: demo/ornek olabilir) | [N dosya] = N farkli JS'te geciyor")
		if b.Sensitive == "" {
			p("  (bulunamadi)")
		} else {
			w.WriteString(b.Sensitive)
		}
		p("")
		p("## 5) SOURCE MAP  (JS'lerin isaret ettigi .map dosyalari; kaynaklari bolum 1-4'teki analizden gecti)")
		if b.SourceMap == "" {
			p("  (bulunamadi)")
		} else {
			w.WriteString(b.SourceMap)
		}
		return nil
	})
}

// keepJS indirilen JS'leri, map.tsv'yi ve source map'leri <ad>_js/ altina kopyalar.
func (s *scan) keepJS() error {
	if err := s.st.CopyTo(s.paths.jsDir); err != nil {
		return err
	}
	var mt strings.Builder
	for _, r := range s.rows {
		mt.WriteString(r.Hash + "\t" + r.URL + "\t" + r.Via + "\n")
	}
	if err := os.WriteFile(filepath.Join(s.paths.jsDir, "map.tsv"), []byte(mt.String()), 0o644); err != nil {
		return err
	}
	var ms strings.Builder
	for _, r := range s.mapRefs {
		ms.WriteString(r.URL + "\t" + r.JSURL + "\t" + r.JSHash + "\t" + r.Kind + "\n")
	}
	return os.WriteFile(filepath.Join(s.paths.jsDir, "maps", "maps.txt"), []byte(ms.String()), 0o644)
}
