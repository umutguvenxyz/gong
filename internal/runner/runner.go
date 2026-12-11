// Package runner gong'un uctan uca akisini yonetir:
//
//	hedefler -> scope -> crawl (+ pasif) -> JS filtresi -> indirme -> source map ->
//	analiz -> .gongignore -> (dogrulama) -> rapor (metin + JSON + SARIF + log; DIFF ile [yeni])
//
// Asamalar sirali, her asamanin ici paraleldir; terminal / log satirlari bash ile aynidir.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/crawl"
	"github.com/umutguvenxyz/gong/internal/extract"
	"github.com/umutguvenxyz/gong/internal/fetch"
	"github.com/umutguvenxyz/gong/internal/ignore"
	"github.com/umutguvenxyz/gong/internal/report"
	"github.com/umutguvenxyz/gong/internal/scope"
	"github.com/umutguvenxyz/gong/internal/store"
)

// Options calistirma ortami (testlerde her sey enjekte edilebilir).
type Options struct {
	Config      *config.Config
	Crawler     crawl.Crawler // nil = katana kutuphanesi
	Passive     crawl.Passive // nil = gau / waybackurls / yerlesik Wayback
	Stdin       io.Reader
	StdinIsPipe bool
	Stdout      io.Writer
	Stderr      io.Writer
	Now         func() time.Time
}

// ExitError cikis kodlu hata (mesaj zaten yazildi ya da yazilacak).
type ExitError struct {
	Code  int
	Msg   string
	Usage bool
}

func (e *ExitError) Error() string { return e.Msg }

func fail(msg string) error      { return &ExitError{Code: 1, Msg: msg} }
func failUsage(msg string) error { return &ExitError{Code: 1, Msg: msg, Usage: true} }
func isTargetFile(a string) bool { return hasAnySuffix(a, ".txt", ".lst", ".list", ".csv") }
func hasAnySuffix(s string, x ...string) bool {
	for _, v := range x {
		if strings.HasSuffix(s, v) {
			return true
		}
	}
	return false
}

// inputs konumsal argumanlari cozer: var olan dosya -> liste, "-" -> stdin, gerisi hedef.
// Dosya gibi gorunen ama olmayan (.txt/.lst/.list/.csv) -> hata (yazim hatasi taranmasin).
func inputs(o *Options) (lines []string, desc string, err error) {
	c := o.Config
	seen := map[string]bool{}
	var descs []string
	useStdin := false
	for _, a := range c.Targets {
		if a == "" {
			continue
		}
		if a == "-" {
			useStdin = true
			descs = append(descs, "stdin")
			continue
		}
		if st, e := os.Stat(a); e == nil && st.Mode().IsRegular() {
			f, e := os.Open(a)
			if e != nil {
				return nil, "", fail("dosya okunamadi: " + a)
			}
			lines = scope.CleanLines(f, seen, lines)
			f.Close()
			descs = append(descs, a)
			continue
		}
		switch {
		case isTargetFile(a):
			return nil, "", fail("dosya bulunamadi: " + a)
		case strings.ContainsAny(a, " \t\n\r\v\f"):
			return nil, "", fail("gecersiz hedef (bosluk iceriyor): " + a)
		}
		if st, e := os.Stat(a); e == nil && st.IsDir() {
			return nil, "", fail("klasor hedef olamaz: " + a)
		}
		lines = scope.CleanLines(strings.NewReader(a), seen, lines)
		descs = append(descs, a)
	}
	if len(c.Targets) == 0 {
		if !o.StdinIsPipe {
			return nil, "", &ExitError{Code: 1, Usage: true}
		}
		useStdin = true
		descs = []string{"stdin"}
	}
	if useStdin && o.Stdin != nil {
		lines = scope.CleanLines(o.Stdin, seen, lines)
	}
	if len(lines) == 0 {
		return nil, "", failUsage("hedef yok (dosya/stdin bos)")
	}
	return lines, strings.Join(descs, " "), nil
}

// outPaths sonuc / log / json / js klasoru yollari.
type outPaths struct{ txt, base, log, json, sarif, jsDir string }

func paths(c *config.Config, now time.Time) (outPaths, error) {
	out := c.Output
	if out == "" {
		out = "gong_" + now.Format("20060102_150405") + ".txt"
	}
	base := strings.TrimSuffix(out, ".txt")
	p := outPaths{txt: out, base: base, json: base + ".json", sarif: base + ".sarif", jsDir: base + "_js"}
	if c.Log {
		p.log = base + ".log"
	}
	dir := filepath.Dir(out)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() || !writable(dir) {
		return p, fail("sonuc klasoru yok / yazilamiyor: " + dir)
	}
	return p, nil
}

func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".gong-yazma-testi-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

// Run tum taramayi calistirir. Donen hata *ExitError ise cikis kodu ondadir.
func Run(ctx context.Context, o *Options) error {
	if o.Now == nil {
		o.Now = time.Now
	}
	c := o.Config
	lines, desc, err := inputs(o)
	if err != nil {
		return err
	}
	p, err := paths(c, o.Now())
	if err != nil {
		return err
	}
	hosts := scope.Hosts(lines)
	sc, err := scope.New(hosts, c.ScopeOnly, c.CloudRE)
	if err != nil {
		return fail("gecersiz CLOUD_RE: " + err.Error())
	}
	eng, err := extract.New(c, sc)
	if err != nil {
		return fail(err.Error())
	}
	jsFilter, err := crawl.NewFilter(c)
	if err != nil {
		return fail("gecersiz VENDOR_RE / VENDOR_PATH_RE / INFRA_RE: " + err.Error())
	}
	ign, err := ignore.Load(c.IgnoreFile, c.IgnoreExplicit)
	if err != nil {
		return fail("IGNORE_FILE okunamadi: " + err.Error())
	}
	known, nOld, err := loadDiff(c.Diff)
	if err != nil {
		return fail("DIFF okunamadi: " + err.Error())
	}
	st, err := store.New()
	if err != nil {
		return fail("gecici klasor olusturulamadi: " + err.Error())
	}
	defer st.Close()
	lg, err := newLogger(o.Stdout, o.Stderr, p.log, c.Verbose, c.Quiet, o.Now)
	if err != nil {
		return fail("log dosyasi yazilamiyor: " + p.log)
	}
	defer lg.close()

	s := &scan{
		o: o, c: c, lg: lg, sc: sc, eng: eng, st: st, jsFilter: jsFilter, paths: p,
		lines: lines, hosts: hosts, desc: desc, ign: ign, known: known, nOld: nOld,
		client: fetch.New(c.UA, sc, c.Rate),
	}
	if o.Crawler == nil {
		s.crawler = &crawl.Katana{Depth: c.Depth, Concurrency: c.Conc, Parallelism: c.KPar, Duration: c.KTime, RateLimit: c.Rate}
	} else {
		s.crawler = o.Crawler
	}
	if c.Passive {
		s.passive = o.Passive
		if s.passive == nil {
			s.passive = crawl.DetectPassive(c.UA)
		}
	}
	err = s.run(ctx)
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		lg.say("    [!] iptal edildi (Ctrl+C); gecici dosyalar siliniyor")
		return &ExitError{Code: 130, Msg: ""}
	}
	return err
}

// loadDiff onceki taramanin JSON'undan bulgu anahtarlarini okur ("" = fark modu kapali).
func loadDiff(path string) (map[string]bool, int, error) {
	if path == "" {
		return nil, 0, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var d report.Document
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, 0, fmt.Errorf("%s: gong JSON raporu degil: %v", path, err)
	}
	if d.Tool != "gong" && d.Tool != "bulur" {
		return nil, 0, fmt.Errorf("%s: gong JSON raporu degil (tool=%q)", path, d.Tool)
	}
	known := make(map[string]bool, len(d.Findings))
	for _, f := range d.Findings {
		known[report.DiffKey(f.Type, f.Category, f.Value)] = true
	}
	return known, len(d.Findings), nil
}

// Main cmd/gong icin: hata mesajini / kullanimi yazar, cikis kodunu dondurur.
func Main(ctx context.Context, o *Options) int {
	err := Run(ctx, o)
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Msg != "" {
			fmt.Fprintf(o.Stderr, "[!] %s\n", ee.Msg)
		}
		if ee.Usage {
			fmt.Fprint(o.Stderr, config.Usage())
		}
		return ee.Code
	}
	fmt.Fprintf(o.Stderr, "[!] %v\n", err)
	return 1
}
