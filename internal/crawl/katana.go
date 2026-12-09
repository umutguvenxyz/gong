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
			if ctx.Err() == nil {
				emit(r.Request.URL)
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
