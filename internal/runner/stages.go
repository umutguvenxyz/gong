package runner

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/crawl"
	"github.com/umutguvenxyz/gong/internal/extract"
	"github.com/umutguvenxyz/gong/internal/fetch"
	"github.com/umutguvenxyz/gong/internal/ignore"
	"github.com/umutguvenxyz/gong/internal/inline"
	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/report"
	"github.com/umutguvenxyz/gong/internal/scope"
	"github.com/umutguvenxyz/gong/internal/sourcemap"
	"github.com/umutguvenxyz/gong/internal/store"
	"github.com/umutguvenxyz/gong/internal/verify"
)

// scan tek bir calistirmanin durumu.
type scan struct {
	o        *Options
	c        *config.Config
	lg       *logger
	sc       *scope.Scope
	eng      *extract.Engine
	st       *store.Store
	jsFilter *crawl.Filter
	client   *fetch.Client
	crawler  crawl.Crawler
	passive  crawl.Passive
	paths    outPaths
	lines    []string
	hosts    []string
	desc     string
	started  time.Time

	// sayaclar (ozet / JSON)
	nCrawl, nJS, nSkip      int
	nQueue                  int
	nOK, nErr, nAtla, nUniq int
	// .gongignore ve DIFF
	ign     *ignore.List
	known   map[string]bool
	nOld    int
	nIgnore int

	// inline (HTML sayfasindaki gomulu script'ler)
	pageSeen                     map[string]bool
	nPages, nInline, nInlineUniq int

	rows    []report.Row
	mapRefs []*sourcemap.Ref
	maps    []report.MapInfo
	results map[string][]model.Finding
	verify  []report.VerifyRow
}

type job struct {
	idx     int
	url     string
	via     string
	timeout time.Duration
}

func (s *scan) run(ctx context.Context) error {
	c, lg := s.c, s.lg
	s.started = s.o.Now()
	logTxt := ""
	if s.paths.log != "" {
		logTxt = " | log: " + s.paths.log
	}
	ptool := ""
	if s.passive != nil {
		ptool = " | pasif: " + s.passive.Name()
	}
	lg.say(fmt.Sprintf("# gong basladi: %s | hedef: %s | sonuc: %s%s%s", dateStr(s.started), s.desc, s.paths.txt, logTxt, ptool))
	if s.ign != nil && len(s.ign.Rules) > 0 {
		lg.say(fmt.Sprintf("    [i] %s: %d susturma kurali", s.ign.Path, len(s.ign.Rules)))
	}
	if s.known != nil {
		lg.say(fmt.Sprintf("    [i] fark modu: %s (%d onceki bulgu); yeniler [yeni] etiketli", c.Diff, s.nOld))
	}

	// --- 1b) pasif kaynak: katana ile PARALEL ---
	type passiveOut struct {
		urls []string
		err  error
	}
	var pch chan passiveOut
	if s.passive != nil {
		pch = make(chan passiveOut, 1)
		go func() {
			u, err := s.passive.URLs(ctx, s.hosts)
			pch <- passiveOut{crawl.FilterJS(u), err}
		}()
		lg.say(fmt.Sprintf("%s [*] pasif: %s arka planda calisiyor (%d domain)", lg.ts(), s.passive.Name(), len(s.hosts)))
	}

	// --- 1) crawl (dogrudan JS hedefleri crawl edilmez, aynen indirilir) ---
	direct, crawlLines := splitDirect(s.lines)
	var queue []job
	inQueue := map[string]bool{}
	for _, u := range direct {
		inQueue[u] = true
		queue = append(queue, job{idx: len(queue), url: u, via: model.ViaDirect, timeout: 30 * time.Second})
	}
	var jsURLs []string
	if len(crawlLines) > 0 {
		var err error
		jsURLs, err = s.crawl(ctx, crawlLines)
		if err != nil && ctx.Err() != nil {
			return ctx.Err()
		}
	} else {
		lg.say(fmt.Sprintf("%s [*] 1/4 crawl yok: %d dogrudan JS hedefi", lg.ts(), len(direct)))
	}
	if len(direct) > 0 && len(crawlLines) > 0 {
		lg.say(fmt.Sprintf("%s     -> +%d dogrudan JS hedefi (crawl edilmeden indirilecek)", lg.ts(), len(direct)))
	}
	for _, u := range jsURLs {
		if !inQueue[u] {
			inQueue[u] = true
			queue = append(queue, job{idx: len(queue), url: u, via: model.ViaKatana, timeout: 30 * time.Second})
		}
	}

	// --- 1c) pasif sonuclari birlestir ---
	if pch != nil {
		var po passiveOut
		select {
		case po = <-pch:
		default:
			lg.say(fmt.Sprintf("%s     pasif: %s bitmesi bekleniyor...", lg.ts(), s.passive.Name()))
			select {
			case po = <-pch:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		alive, nraw, ncand := s.mergePassive(ctx, po.urls, append(direct, jsURLs...))
		for _, u := range alive {
			queue = append(queue, job{idx: len(queue), url: u, via: model.ViaPassive, timeout: c.PMaxTime})
		}
		lg.say(fmt.Sprintf("%s     -> pasif: %d arsiv JS URL, %d yeni (dedup/filtre sonrasi), %d indirilecek (canli)", lg.ts(), nraw, ncand, len(alive)))
		if nraw == 0 && po.err != nil {
			lg.sink("        " + po.err.Error())
		}
	}
	s.nQueue = len(queue)
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// --- 2) indirme ---
	s.download(ctx, queue)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// --- 2b) source map ---
	s.sourceMaps(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// --- 3) analiz ---
	s.extract(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// --- 3b) dogrulama ---
	if c.Verify {
		s.verifyRefs(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return s.writeReports()
}

// crawl katana (ya da sahte crawler) ile JS URL'lerini toplar ve filtreler.
func (s *scan) crawl(ctx context.Context, lines []string) ([]string, error) {
	c, lg := s.c, s.lg
	t0 := lg.elapsed()
	kt := ""
	if c.KTime > 0 {
		kt = ", hedef basina max " + strings.TrimSuffix(strings.TrimSuffix(c.KTime.String(), "0s"), "0m")
	}
	lg.say(fmt.Sprintf("%s [*] 1/4 Katana crawl: %d hedef, derinlik=%d%s", lg.ts(), len(lines), c.Depth, kt))
	if !c.Verbose {
		lg.say("         (gezilen her URL'yi gormek icin -v; sadece bulunan JS'ler listelenir)")
	}
	var js []string
	seen := map[string]bool{}
	hosts := map[string]bool{}
	emit := func(raw string) {
		u := crawl.StripFragment(raw)
		if u == "" {
			return
		}
		s.nCrawl++
		h := scope.HostOf(u)
		hosts[h] = true
		if c.Verbose {
			lg.term("    [url] " + u)
		}
		if crawl.IsJS(u) && !seen[u] {
			seen[u] = true
			switch r := s.jsFilter.Check(u); r {
			case crawl.ThirdParty:
				lg.detail("    [js] ELENDI (3rd-party) " + u)
				s.nSkip++
			case crawl.Infra:
				lg.detail("    [js] ELENDI (altyapi)   " + u)
				s.nSkip++
			case crawl.Vendor:
				lg.detail("    [js] ELENDI (vendor)    " + u)
				s.nSkip++
			default:
				lg.detail("    [js] bulundu            " + u)
				js = append(js, u)
				s.nJS++
			}
		}
		if lg.progressOn() && s.nCrawl%40 == 0 {
			lg.mu.Lock()
			fmt.Fprintf(lg.errw, "\r    crawl: %d URL gezildi | %d JS | ~%d/%d host   ", s.nCrawl, s.nJS, len(hosts), len(lines))
			lg.mu.Unlock()
		}
	}
	inl := ""
	if ps, ok := s.crawler.(crawl.PageSource); ok && c.Inline {
		s.pageSeen = map[string]bool{}
		ps.OnPage(s.onPage)
		inl = "on"
	}
	err := s.crawler.Crawl(ctx, lines, emit)
	if lg.progressOn() {
		lg.mu.Lock()
		fmt.Fprintf(lg.errw, "\r    crawl: %d URL gezildi | %d JS | ~%d/%d host            \n", s.nCrawl, s.nJS, len(hosts), len(lines))
		lg.mu.Unlock()
	}
	lg.say(fmt.Sprintf("%s     -> %d URL gezildi, %d JS URL alindi, %d elendi (%ds)", lg.ts(), s.nCrawl, s.nJS, s.nSkip, lg.elapsed()-t0))
	if inl != "" && s.nInline > 0 {
		lg.say(fmt.Sprintf("%s     -> inline: %d sayfada %d gomulu script / JSON (%d benzersiz icerik; ek istek yok)", lg.ts(), s.nPages, s.nInline, s.nInlineUniq))
	}
	if s.nCrawl == 0 {
		lg.say("    [!] katana hic URL dondurmedi. Hedefler erisilebilir mi? katana hata ciktisi:")
		var errs []string
		if k, ok := s.crawler.(*crawl.Katana); ok {
			errs = k.Errors
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		if len(errs) > 5 {
			errs = errs[len(errs)-5:]
		}
		for _, e := range errs {
			lg.sink("        " + e)
		}
	}
	return js, err
}

// splitDirect hedef satirlarini ayirir: yolu .js / .mjs / .cjs ile biten satirlar dogrudan
// indirilecek JS URL'leridir (sema yoksa https://), gerisi crawl'a gider. Kullanici dosyayi
// acikca istedigi icin vendor / 3rd-party filtresi uygulanmaz; scope zaten hedefin hostu.
func splitDirect(lines []string) (direct, rest []string) {
	seen := map[string]bool{}
	for _, l := range lines {
		u := strings.Fields(l)[0]
		if !strings.Contains(u, "://") {
			u = "https://" + u
		}
		u = crawl.StripFragment(u)
		if crawl.IsJS(u) {
			if !seen[u] {
				seen[u] = true
				direct = append(direct, u)
			}
			continue
		}
		rest = append(rest, l)
	}
	return direct, rest
}

// onPage katana'nin indirdigi HTML sayfasindaki gomulu script'leri kaydeder (scope ici,
// sayfa basina bir kez). Cagrilar crawler tarafindan siralanir.
func (s *scan) onPage(p crawl.Page) {
	u := crawl.StripFragment(p.URL)
	if u == "" || s.pageSeen[u] || !s.sc.InScope(u) {
		return
	}
	s.pageSeen[u] = true
	scripts := inline.Scripts(p.Body, int(s.c.MinJSSize))
	if len(scripts) == 0 {
		return
	}
	s.nPages++
	for i, sc := range scripts {
		h, existed, err := s.st.Put(sc.Body)
		if err != nil {
			s.lg.detail("    [inline] HATA  kaydedilemedi: " + err.Error() + "   " + u)
			continue
		}
		s.nInline++
		if !existed {
			s.nInlineUniq++
		}
		ref := fmt.Sprintf("%s#inline-%d", u, i+1)
		t := ""
		if sc.Type != "" {
			t = "  (" + sc.Type + ")"
		}
		s.lg.detail(fmt.Sprintf("    [inline] %dB  %s%s", len(sc.Body), ref, t))
		s.rows = append(s.rows, report.Row{Hash: h, URL: ref, Via: model.ViaInline})
	}
}

// mergePassive arsiv URL'lerini katana ile tekiller, filtreler, scope disini atar ve
// canlilik kontrolu yapar (httpx -mc 200 karsiligi; yerlesik).
func (s *scan) mergePassive(ctx context.Context, raw, katana []string) (alive []string, nraw, ncand int) {
	lg := s.lg
	nraw = len(raw)
	k := map[string]bool{}
	for _, u := range katana {
		k[model.StripQuery(u)] = true
	}
	seen := map[string]bool{}
	var cand []string
	for _, line := range raw {
		u := model.StripQuery(line)
		if k[u] || seen[u] {
			continue
		}
		seen[u] = true
		switch s.jsFilter.Check(u) {
		case crawl.ThirdParty:
			lg.logOnly("    [js] ELENDI (3rd-party) " + u + " (pasif)")
			continue
		case crawl.Infra:
			lg.logOnly("    [js] ELENDI (altyapi)   " + u + " (pasif)")
			continue
		case crawl.Vendor:
			lg.logOnly("    [js] ELENDI (vendor)    " + u + " (pasif)")
			continue
		}
		if !s.sc.InScope(u) { // ilke 5: scope disi hosta istek yok (arsiv baska host dondurebilir)
			lg.logOnly("    [js] ELENDI (scope disi) " + u + " (pasif)")
			continue
		}
		cand = append(cand, u)
	}
	ncand = len(cand)
	alive = s.aliveCheck(ctx, cand)
	for _, u := range alive {
		lg.detail("    [js] bulundu (pasif)    " + u)
	}
	return alive, nraw, ncand
}

// aliveCheck 200 donen URL'leri birakir (httpx -mc 200 karsiligi: 50 paralel, 10 sn).
func (s *scan) aliveCheck(ctx context.Context, urls []string) []string {
	ok := make([]bool, len(urls))
	parallel(ctx, len(urls), 50, func(i int) {
		// GET (httpx gibi); govde okunmaz (MaxSize 1: sadece durum kodu)
		r := s.client.Get(ctx, fetch.Request{URL: urls[i], Timeout: 10 * time.Second, MaxSize: 1})
		ok[i] = r.Code == 200 && r.Err == ""
	})
	var out []string
	for i, u := range urls {
		if ok[i] {
			out = append(out, u)
		}
	}
	return out
}

// parallel n isi en fazla w paralel calistirir.
func parallel(ctx context.Context, n, w int, fn func(i int)) {
	if w < 1 {
		w = 1
	}
	var wg sync.WaitGroup
	ch := make(chan int)
	for k := 0; k < w && k < n; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				fn(i)
			}
		}()
	}
	for i := 0; i < n; i++ {
		select {
		case <-ctx.Done():
			close(ch)
			wg.Wait()
			return
		case ch <- i:
		}
	}
	close(ch)
	wg.Wait()
}

// download kuyruktaki JS'leri indirir, siniflandirir, kaydeder ve map referanslarini bulur.
func (s *scan) download(ctx context.Context, queue []job) {
	c, lg := s.c, s.lg
	t0 := lg.elapsed()
	lg.say(fmt.Sprintf("%s [*] 2/4 JS dosyalari indiriliyor (%d paralel)...", lg.ts(), c.DLJobs))
	type dlRes struct {
		row    *report.Row
		status fetch.Status
		ref    *sourcemap.Ref
	}
	res := make([]dlRes, len(queue))
	var done atomic.Int64
	stop := lg.progress("indiriliyor:", len(queue), func() int { return int(done.Load()) })
	parallel(ctx, len(queue), c.DLJobs, func(i int) {
		defer done.Add(1)
		j := queue[i]
		r := s.client.Get(ctx, fetch.Request{URL: j.url, Timeout: j.timeout, MaxSize: c.MaxJSSize})
		d := fetch.Classify(r, j.url, c.MinJSSize, c.MaxJSSize)
		res[i].status = d.Status
		if d.Status != fetch.StatusOK {
			lg.detail(d.Log)
			return
		}
		h, existed, err := s.st.Put(r.Body)
		if err != nil {
			lg.detail("    [dl] HATA  kaydedilemedi: " + err.Error() + "   " + j.url)
			res[i].status = fetch.StatusError
			return
		}
		note := ""
		if r.FinalURL != j.url {
			note = "  (yonlendi -> " + r.FinalURL + ")"
		}
		if d.JSON {
			note += "  (json)"
		}
		same := ""
		if existed {
			same = "(ayni icerik zaten var) "
		}
		lg.detail(fmt.Sprintf("    [dl] OK    %dB  %s  %s%s%s", len(r.Body), d.Media, same, j.url, note))
		res[i].row = &report.Row{Hash: h, URL: j.url, Via: j.via}
		res[i].ref = sourcemap.Discover(r.Body, r.Header, r.FinalURL, j.url, h, c.MapGuess, c.MaxMapSize, lg.detail)
	})
	stop()
	for _, r := range res {
		switch r.status {
		case fetch.StatusOK:
			s.nOK++
		case fetch.StatusError:
			s.nErr++
		case fetch.StatusSkip:
			s.nAtla++
		}
		if r.row != nil {
			s.rows = append(s.rows, *r.row)
		}
		if r.ref != nil {
			s.mapRefs = append(s.mapRefs, r.ref)
		}
	}
	s.nUniq = s.st.Len() - s.nInlineUniq
	lg.say(fmt.Sprintf("%s     -> %d indirildi (%d benzersiz icerik), %d hata, %d atlandi (%ds)", lg.ts(), s.nOK, s.nUniq, s.nErr, s.nAtla, lg.elapsed()-t0))
}

// sourceMaps map referanslarini tekiller, scope icindekileri indirir / dogrular / acar.
func (s *scan) sourceMaps(ctx context.Context) {
	c, lg := s.c, s.lg
	t0 := lg.elapsed()
	var refs []*sourcemap.Ref
	seen := map[string]bool{}
	for _, r := range s.mapRefs {
		if !seen[r.URL] {
			seen[r.URL] = true
			refs = append(refs, r)
		}
	}
	if len(refs) == 0 {
		hint := ""
		if !c.MapGuess {
			hint = " (MAP_GUESS=1 ile <js>.map tahmini acilabilir)"
		}
		lg.say(fmt.Sprintf("%s [*] 2b/4 source map: referans yok%s", lg.ts(), hint))
		return
	}
	var q []*sourcemap.Ref
	out := 0
	for _, r := range refs {
		if r.Inline != nil || s.sc.InScope(r.URL) {
			q = append(q, r)
		} else {
			lg.logOnly(fmt.Sprintf("    [map] ATLA  scope disi map URL (istek atilmadi)  %s   %s", r.URL, r.JSURL))
			out++
		}
	}
	lg.say(fmt.Sprintf("%s [*] 2b/4 source map: %d referans, %d islenecek, %d scope disi", lg.ts(), len(refs), len(q), out))
	type mres struct {
		status string
		info   *report.MapInfo
		rows   []report.Row
	}
	res := make([]mres, len(q))
	var done atomic.Int64
	stop := lg.progress("map:        ", len(q), func() int { return int(done.Load()) })
	parallel(ctx, len(q), c.DLJobs, func(i int) {
		defer done.Add(1)
		res[i].status, res[i].info, res[i].rows = s.openMap(ctx, q[i])
	})
	stop()
	var ok, inv, herr, nsrc int
	for _, r := range res {
		switch r.status {
		case "ok":
			ok++
		case "gecersiz":
			inv++
		case "hata":
			herr++
		}
		if r.info != nil {
			s.maps = append(s.maps, *r.info)
		}
		s.rows = append(s.rows, r.rows...)
		nsrc += len(r.rows)
	}
	lg.say(fmt.Sprintf("%s     -> %d map acildi (%d icerikli kaynak), %d gecersiz, %d hata (%ds)", lg.ts(), ok, nsrc, inv, herr, lg.elapsed()-t0))
}

func (s *scan) openMap(ctx context.Context, r *sourcemap.Ref) (string, *report.MapInfo, []report.Row) {
	c, lg := s.c, s.lg
	body := r.Inline
	if body == nil {
		res := s.client.Get(ctx, fetch.Request{URL: r.URL, Timeout: 60 * time.Second, MaxSize: c.MaxMapSize})
		switch {
		case res.Err == fetch.ErrOutOfScope:
			lg.detail(fmt.Sprintf("    [map] ATLA  scope disina yonlendi -> %s   %s", res.Location, r.URL))
			return "atla", nil, nil
		case res.Err == fetch.ErrTooMany:
			lg.detail("    [map] HATA  cok fazla yonlendirme (>5)   " + r.URL)
			return "hata", nil, nil
		case res.TooBig:
			lg.detail(fmt.Sprintf("    [map] ATLA  cok buyuk (>%dB)   %s", c.MaxMapSize, r.URL))
			return "atla", nil, nil
		case res.Code == 0:
			lg.detail("    [map] HATA  baglanti yok / zaman asimi   " + r.URL)
			return "hata", nil, nil
		case res.Code < 200 || res.Code > 299:
			lg.detail(fmt.Sprintf("    [map] HATA  HTTP %03d   %s", res.Code, r.URL))
			return "hata", nil, nil
		}
		body = res.Body
	}
	srcs, ok := sourcemap.Parse(body, c.MapSkipVendor)
	if !ok {
		lg.detail("    [map] ATLA  gecersiz map (JSON degil / version+mappings yok)   " + r.URL)
		return "gecersiz", nil, nil
	}
	if c.KeepJS {
		_, _ = s.st.PutMap(body)
	}
	info := &report.MapInfo{URL: r.URL, JSURL: r.JSURL, JSHash: r.JSHash, Kind: r.Kind, N: len(srcs)}
	var rows []report.Row
	for _, src := range srcs {
		flag := byte('-')
		if src.Vendor {
			info.Vendor++
			flag = 'v'
		}
		if len(src.Content) > 0 {
			h, _, err := s.st.Put(src.Content)
			if err == nil {
				rows = append(rows, report.Row{Hash: h, URL: r.URL + model.MapSep + src.Display, Via: model.ViaMap})
				info.WithContent++
				flag = 'c'
			}
		}
		info.Sources = append(info.Sources, report.MapSource{Path: src.Display, Flag: flag})
	}
	lg.detail(fmt.Sprintf("    [map] OK    %d kaynak (%d icerikli, %d vendor atlandi)   %s", info.N, info.WithContent, info.Vendor, r.URL))
	return "ok", info, rows
}

// extract her benzersiz icerigi analiz eder (CPU sayisi kadar paralel).
func (s *scan) extract(ctx context.Context) {
	c, lg := s.c, s.lg
	n := s.st.Len()
	lg.say(fmt.Sprintf("%s [*] 3/4 API yolu / secret / hassas dosya cikariliyor (%d dosya)...", lg.ts(), n))
	type work struct{ hash, url string }
	var list []work
	seen := map[string]bool{}
	for _, r := range s.rows {
		if !seen[r.Hash] {
			seen[r.Hash] = true
			list = append(list, work{r.Hash, r.URL})
		}
	}
	for _, h := range s.st.Hashes() { // olmamali ama: satirsiz icerik de analiz edilsin
		if !seen[h] {
			seen[h] = true
			list = append(list, work{h, h})
		}
	}
	results := make([]*extract.Result, len(list))
	var done, ignored atomic.Int64
	stop := lg.progress("araniyor:   ", len(list), func() int { return int(done.Load()) })
	parallel(ctx, len(list), runtime.NumCPU(), func(i int) {
		defer done.Add(1)
		w := list[i]
		b, err := s.st.Get(w.hash)
		if err != nil {
			return
		}
		res := s.eng.Analyze(b)
		if n := s.ign.Apply(res.Findings); n > 0 {
			ignored.Add(int64(n))
		}
		results[i] = res
		if !c.KeepJS {
			s.st.Remove(w.hash)
		}
		disp := w.url
		if m, p, ok := report.SplitMapURL(w.url); ok {
			disp = m + " -> " + p
		}
		for _, v := range res.ScopeOut {
			lg.logOnly("    [scope] disarida  " + v + "  <= " + disp)
		}
		switch res.AST {
		case "ok", "kapali":
		case "buyuk":
			lg.detail(fmt.Sprintf("    [ast] atlandi (dosya > AST_MAX=%dB; regex sonucu kullanildi)   %s", c.ASTMax, disp))
		default:
			lg.detail("    [ast] ayristirilamadi (regex yedegi): " + shorten(res.AST, 120) + "   " + disp)
		}
		if len(res.Findings) == 0 {
			lg.detail("    [ara] temiz            " + disp)
		} else {
			lg.detail("    [ara] " + res.Counts() + "   " + disp)
		}
	})
	stop()
	s.nIgnore = int(ignored.Load())
	if s.nIgnore > 0 {
		lg.detail(fmt.Sprintf("    [ignore] %d bulgu .gongignore ile susturuldu ([gurultu:%s])", s.nIgnore, ignore.Label))
	}
	s.results = map[string][]model.Finding{}
	for i, r := range results {
		if r != nil {
			s.results[list[i].hash] = r.Findings
		}
	}
}

func shorten(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// verifyRefs hassas dosya referanslarini kontrol eder (VERIFY=1).
func (s *scan) verifyRefs(ctx context.Context) {
	c, lg := s.c, s.lg
	t0 := lg.elapsed()
	rate := "hiz siniri yok"
	if c.VerifyRate > 0 {
		rate = fmt.Sprintf("%g istek/sn", c.VerifyRate)
	}
	lg.say(fmt.Sprintf("%s [*] 3b/4 hassas dosya dogrulama (VERIFY=1; en fazla %d URL, %s, HEAD + Range 0-2047)...", lg.ts(), c.VerifyMax, rate))
	// hash -> baz URL (map kaynaginda map URL'si)
	base := map[string]string{}
	for _, r := range s.rows {
		if _, ok := base[r.Hash]; !ok {
			u := r.URL
			if r.Via == model.ViaMap {
				u, _, _ = report.SplitMapURL(u)
			}
			base[r.Hash] = u
		}
	}
	hashes := make([]string, 0, len(s.results))
	for h := range s.results {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	type cand struct{ g, v, abs string }
	var cands []cand
	for _, h := range hashes {
		for _, f := range s.results[h] {
			if f.Kind == model.KindSensitive && f.Noise == "" { // susturulan referansa istek yok
				cands = append(cands, cand{f.Category, f.Value, scope.Join(base[h], f.Value)})
			}
		}
	}
	outcome := map[string]verify.Outcome{}
	var uniq []string
	for _, cd := range cands {
		if cd.abs != "" {
			if _, ok := outcome[cd.abs]; !ok {
				outcome[cd.abs] = verify.Outcome{}
				uniq = append(uniq, cd.abs)
			}
		}
	}
	lim := fetch.NewLimiter(c.VerifyRate)
	checked := 0
	for _, u := range uniq {
		if ctx.Err() != nil {
			return
		}
		switch {
		case !s.sc.InScope(u):
			lg.detail("    [verify] ATLA  scope disi (istek atilmadi)  " + u)
			outcome[u] = verify.Unchecked("kontrol edilmedi (scope disi)")
		case checked >= c.VerifyMax:
			lg.detail(fmt.Sprintf("    [verify] ATLA  VERIFY_MAX (%d) asildi  %s", c.VerifyMax, u))
			outcome[u] = verify.Unchecked("kontrol edilmedi (VERIFY_MAX)")
		default:
			checked++
			o := verify.One(ctx, s.client, lim, u)
			outcome[u] = o
			note := ""
			if o.Note != "" {
				note = "  (" + o.Note + ")"
			}
			lg.detail(fmt.Sprintf("    [verify] %-12s %-4s %-28s %sB  %s%s   %s", o.Status, o.HTTP, o.ContentType, o.Length, o.FinalURL, note, u))
		}
	}
	cnt := map[string]int{}
	for _, cd := range cands {
		o, ok := outcome[cd.abs]
		if cd.abs == "" || !ok {
			o = verify.Unchecked("kontrol edilmedi (URL cozulemedi)")
		}
		s.verify = append(s.verify, report.VerifyRow{Group: cd.g, Value: cd.v, AbsURL: cd.abs, Outcome: o})
		cnt[o.Status]++
	}
	lg.say(fmt.Sprintf("%s     -> %d URL kontrol edildi: %d dogrulandi, %d erisilebilir, %d referans (deger bazli, %ds)",
		lg.ts(), checked, cnt[verify.StVerified], cnt[verify.StReachable], cnt[verify.StRef], lg.elapsed()-t0))
}
