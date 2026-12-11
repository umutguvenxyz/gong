package crawl

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/katana/pkg/engine/standard"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
)

// Katana katana kutuphanesiyle crawl (bash: katana -jc -d DEPTH -c CONC -p KPAR [-ct KTIME]).
// Varsayilan field scope (rdn) kullanilir: katana kendi hedefinin kok domaini disina cikmaz.
type Katana struct {
	Depth, Concurrency, Parallelism int
	Duration                        time.Duration // 0 = sinirsiz (-ct)
	RateLimit                       int           // 0 = katana varsayilani (150/sn)
	// Errors crawl sirasinda olusan hedef hatalari (terminalde "katana hata ciktisi").
	Errors []string
	mu     sync.Mutex
	page   func(Page)
}

// OnPage HTML sayfa govdeleri icin geri cagirim (inline script taramasi; ek istek yok).
func (k *Katana) OnPage(fn func(Page)) { k.page = fn }

// isHTML yanit HTML mi: Content-Type, yoksa govdenin basi.
func isHTML(h map[string]string, body string) bool {
	for k, v := range h {
		if strings.EqualFold(k, "content-type") {
			return strings.Contains(strings.ToLower(v), "html")
		}
	}
	head := body
	if len(head) > 512 {
		head = head[:512]
	}
	head = strings.ToLower(head)
	return strings.Contains(head, "<html") || strings.Contains(head, "<!doctype html") || strings.Contains(head, "<script")
}

// Name crawler adi.
func (k *Katana) Name() string { return "katana" }

// discard gologger ciktisini yutar: katana'nin stdout'a yazdigi sonuc satirlari ve
// bilgi mesajlari gong'un terminal ciktisini bozmasin.
type discard struct{}

func (discard) Write([]byte, levels.Level) {}

// Crawl hedefleri katana ile gezer.
func (k *Katana) Crawl(ctx context.Context, targets []string, emit func(string)) error {
	gologger.DefaultLogger.SetWriter(discard{})
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	var emu sync.Mutex
	rate := k.RateLimit
	if rate <= 0 {
		rate = 150
	}
	opts := &types.Options{
		MaxDepth:           k.Depth,
		FieldScope:         "rdn",
		BodyReadSize:       4 * 1024 * 1024,
		Timeout:            10,
		TimeStable:         1,
		Retries:            1,
		Concurrency:        max(1, k.Concurrency),
		Parallelism:        max(1, k.Parallelism),
		RateLimit:          rate,
		Strategy:           "depth-first",
		ScrapeJSResponses:  true,
		CrawlDuration:      k.Duration,
		MaxFailureCount:    10,
		Silent:             true,
		NoColors:           true,
		DisableUpdateCheck: true,
		OnResult: func(r output.Result) {
			if r.Request == nil || r.Request.URL == "" {
				return
			}
			emu.Lock()
			defer emu.Unlock()
			if ctx.Err() != nil {
				return
			}
			emit(r.Request.URL)
			if k.page != nil && r.Response != nil && r.Response.Body != "" && isHTML(r.Response.Headers, r.Response.Body) {
				k.page(Page{URL: r.Request.URL, Body: []byte(r.Response.Body)})
			}
		},
	}
	copts, err := types.NewCrawlerOptions(opts)
	if err != nil {
		return err
	}
	defer copts.Close()
	cr, err := standard.New(copts)
	if err != nil {
		return err
	}
	defer cr.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		sem := make(chan struct{}, max(1, k.Parallelism))
		var wg sync.WaitGroup
		for _, t := range targets {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(in string) {
				defer wg.Done()
				defer func() { <-sem }()
				if err := cr.Crawl(withScheme(in)); err != nil {
					k.mu.Lock()
					k.Errors = append(k.Errors, in+": "+err.Error())
					k.mu.Unlock()
				}
			}(t)
		}
		wg.Wait()
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done(): // katana iptal desteklemiyor: surec kapanirken goroutine'ler biter
		return ctx.Err()
	}
}

// withScheme katana CLI ile ayni: semasiz girdi port 80/8080 ise http, degilse https.
func withScheme(in string) string {
	l := strings.ToLower(in)
	if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
		return in
	}
	if u, err := url.Parse("//" + in); err == nil && (u.Port() == "80" || u.Port() == "8080") {
		return "http://" + in
	}
	return "https://" + in
}
