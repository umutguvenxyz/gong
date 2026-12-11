// Package extract tek bir JS dosyasini analiz eder: endpoint, websocket, bulut, hassas
// dosya ve secret bulgulari (bash extract()).
//
// Akis:
//
//	ham JS ──► on isleme ──► hassas dosya adaylari ──► scope (api / cloud / out)
//	                    └──► API_RE adaylari (+ AST birlesik yollari) ──► scope
//	                         ──► korunan / NOISE_RE ──► eleme kurallari ──► etiketler
//	ham JS ──► secret (bilinen format + atama + base64)  (secret'lar HER ZAMAN ham dosyada)
//	         + AST'nin birlestirdigi parcali string'ler ("AK"+"IA..") -> bilinen formatlar
//	ham JS ──► GraphQL operasyonlari, Next.js sayfa listesi (rota)
package extract

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/extract/ast"
	"github.com/umutguvenxyz/gong/internal/extract/regex"
	"github.com/umutguvenxyz/gong/internal/extract/secret"
	"github.com/umutguvenxyz/gong/internal/extract/sensitive"
	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/noise"
	"github.com/umutguvenxyz/gong/internal/scope"
)

// Engine dosya analizcisi (goroutine-safe).
type Engine struct {
	scope   *scope.Scope
	cand    *regex.Candidates
	noiseRE *regexp.Regexp
	filter  *noise.EndpointFilter
	labeler *noise.EndpointLabeler
	secrets *secret.Checker
	sens    *sensitive.Checker
	ast     bool
	astMax  int64
}

// New ayarlardan analizci olusturur. Hatali kullanici regex'i burada yakalanir.
func New(c *config.Config, sc *scope.Scope) (*Engine, error) {
	e := &Engine{scope: sc, ast: c.AST, astMax: c.ASTMax}
	var err error
	wrap := func(name string, err error) error { return fmt.Errorf("gecersiz %s: %w", name, err) }
	if e.cand, err = regex.NewCandidates(c.APIRE); err != nil {
		return nil, wrap("API_RE", err)
	}
	if c.NoiseRE != "" {
		if e.noiseRE, err = regexp.Compile("(?i)" + c.NoiseRE); err != nil {
			return nil, wrap("NOISE_RE", err)
		}
	}
	if e.filter, err = noise.NewEndpointFilter(c.Strict, c.ModuleNSRE); err != nil {
		return nil, wrap("MODULE_NS_RE", err)
	}
	e.labeler = noise.NewEndpointLabeler(c.Strict)
	if e.secrets, err = secret.New(c.SecretRE, c.SecretAssignRE, c.SecretRoots, c.SecretDeny, c.Strict); err != nil {
		return nil, wrap("SECRET_RE / SECRET_ASSIGN_RE", err)
	}
	if e.sens, err = sensitive.New(c.SensRE, c.SensGroups); err != nil {
		return nil, wrap("SENS_RE", err)
	}
	return e, nil
}

// Result bir dosyanin analiz sonucu.
type Result struct {
	Findings []model.Finding
	ScopeOut []string // scope disi degerler (sadece log: "[scope] disarida")
	AST      string   // "ok" | "kapali" | "buyuk" | hata mesaji
}

// Counts log satiri sayaclari: [ara] api:N secret:N (...) gurultu:N hassas:N
func (r *Result) Counts() string {
	var api, sec, hi, me, su, nz, hs, gq int
	for _, f := range r.Findings {
		switch {
		case f.Noise != "":
			nz++
		case f.Kind == model.KindEndpoint || f.Kind == model.KindWebSocket:
			api++
		case f.Kind == model.KindGraphQL:
			gq++
		case f.Kind == model.KindSecret:
			sec++
			switch f.Level {
			case model.LevelHigh:
				hi++
			case model.LevelMedium:
				me++
			default:
				su++
			}
		}
		if f.Kind == model.KindSensitive || (f.Kind == model.KindCloud && f.Category != "cloud") {
			hs++
		}
	}
	s := fmt.Sprintf("api:%d secret:%d (yuksek:%d orta:%d supheli:%d) gurultu:%d hassas:%d", api, sec, hi, me, su, nz, hs)
	if gq > 0 {
		s += fmt.Sprintf(" graphql:%d", gq)
	}
	return s
}

var staticExtRe = regexp.MustCompile(`\.(png|jpe?g|gif|svg|css|s[ac]ss|less|woff2?|ttf|eot|otf|ico|webp|avif|bmp|mp[34]|webm|ogg|wav|[mc]?jsx?|vue)$`)
var keepExtRe = regexp.MustCompile(`\.(php[0-9]?|aspx?|ashx|asmx|axd|svc|jsp|jspx|do|action|cgi|pl|cfm)$`)

// protected NOISE_RE'ye girmeyen deger: sunucu uzantili ya da /api/, /admin/.. segmentli
// goreli/mutlak yol (statik dosya uzantisi degil): /api/jquery/proxy, /xmlns/api kaybolmasin.
func protected(v string) bool {
	if model.IsAbsURL(v) {
		return false
	}
	p := model.StripQuery(v)
	if staticExtRe.MatchString(model.LowerASCII(p)) {
		return false
	}
	return keepExtRe.MatchString(p) || (strings.HasPrefix(p, "/") && model.HotPath(p))
}

// Analyze tek dosyayi analiz eder.
func (e *Engine) Analyze(raw []byte) *Result {
	res := &Result{}
	pre := regex.Preprocess(raw)
	imports, events := regex.Context(pre)
	ctx := &noise.LabelCtx{Import: imports, Event: events}

	// --- AST: baglam + birlesik yollar (basarisizsa regex sonucu aynen kullanilir) ---
	var tree *ast.Result
	switch {
	case !e.ast:
		res.AST = "kapali"
	case int64(len(raw)) > e.astMax:
		res.AST = "buyuk"
	default:
		t, err := ast.Analyze(raw)
		if err != nil {
			res.AST = err.Error()
		} else {
			tree, res.AST = t, "ok"
			for k := range t.Imports {
				imports[k] = true
			}
			for k := range t.Events {
				events[k] = true
			}
		}
	}

	add := newCollector(res)

	// --- hassas dosya referanslari (once: bu degerler endpoint listesinde TEKRAR gorunmez) ---
	sensSeen := map[string]bool{}
	for _, r := range e.sens.Scan(pre) {
		sensSeen[r.Value] = true
		switch e.scope.Classify(r.Value) {
		case scope.API:
			add(model.Finding{Kind: model.KindSensitive, Category: r.Group, Level: model.LevelInfo, Value: r.Value})
		case scope.Cloud:
			add(model.Finding{Kind: model.KindCloud, Category: r.Group, Level: model.LevelInfo, Value: r.Value})
		default:
			res.ScopeOut = append(res.ScopeOut, r.Value)
		}
	}

	// --- endpoint adaylari: genis yakala -> siniflandir -> korunan / NOISE_RE ---
	cands := e.cand.Find(pre)
	routes := map[string]bool{}
	nr := nextRoutes(raw)
	for _, r := range nr {
		routes[r] = true
		cands = append(cands, r)
	}
	if tree != nil {
		cands = append(cands, tree.Joined...)
		for r := range tree.Routes {
			routes[r] = true
		}
	}
	var kept []string
	seen := map[string]bool{}
	for _, v := range cands {
		if seen[v] || sensSeen[v] {
			continue
		}
		seen[v] = true
		switch e.scope.Classify(v) {
		case scope.Cloud: // bulut satirlari NOISE'a girmez (bucket'taki .js bile bucket adini verir)
			add(model.Finding{Kind: model.KindCloud, Category: "cloud", Level: model.LevelInfo, Value: v})
			continue
		case scope.Out:
			res.ScopeOut = append(res.ScopeOut, v)
			continue
		}
		if protected(v) || e.noiseRE == nil || !e.noiseRE.MatchString(v) {
			kept = append(kept, v)
		}
	}

	// --- eleme (dosya baglamiyla) + etiket ---
	fctx := e.filter.Context(kept)
	for _, v := range kept {
		isReq := tree != nil && tree.Requests[v]
		isRoute := !isReq && routes[v]
		if isReq || isRoute {
			// AST: kesin istek / rota tablosu. Eleme / etiket kurallari uygulanmaz; sadece yer
			// tutucudan ibaret degerler (${t}/${e}) atilir.
			if e.filter.DropReason(v, fctx) == "sadece-sablon" {
				continue
			}
		} else if e.filter.DropReason(v, fctx) != "" {
			continue
		}
		f := model.Finding{Kind: model.KindEndpoint, Category: "relative", Level: model.LevelInfo, Value: v}
		if model.IsAbsURL(v) {
			f.Category = "absolute"
		}
		if lv := model.LowerASCII(v); strings.HasPrefix(lv, "ws://") || strings.HasPrefix(lv, "wss://") {
			f.Kind, f.Category = model.KindWebSocket, "ws"
		}
		switch {
		case isReq:
			f.Context = model.CtxRequest
		case isRoute:
			f.Context = model.CtxRoute
		default:
			lb := e.labeler.Label(v, ctx)
			f.Noise, f.Weak = lb.Noise, lb.Weak
			if f.Noise == "" && nr != nil && nextInternal[v] {
				f.Noise = "next-ic" // Next.js manifest'indeki /_app, /_error
			}
			switch {
			case imports[v] && !strings.HasPrefix(model.StripQuery(v), "/"):
				f.Context = model.CtxImport
			case events[v] && !strings.HasPrefix(model.StripQuery(v), "/"):
				f.Context = model.CtxEvent
			}
		}
		add(f)
	}

	// --- secret'lar ham dosyadan (+ AST'nin birlestirdigi parcali string'ler) ---
	for _, f := range e.secrets.Scan(raw) {
		add(f)
	}
	if tree != nil && len(tree.Strings) > 0 {
		for _, f := range e.secrets.ScanStrings(tree.Strings) {
			add(f)
		}
	}

	// --- GraphQL operasyonlari ---
	for _, f := range graphQL(raw) {
		add(f)
	}
	return res
}

// newCollector ayni bulguyu (tur + kategori + deger + etiket) dosyada bir kez ekler.
func newCollector(res *Result) func(model.Finding) {
	type key struct {
		k          model.Kind
		cat, v, nz string
		weak       bool
	}
	seen := map[key]bool{}
	return func(f model.Finding) {
		k := key{f.Kind, f.Category, f.Value, f.Noise, f.Weak}
		if f.Kind == model.KindSecret {
			k.cat = string(f.Level) + "/" + f.Category
		}
		if seen[k] {
			return
		}
		seen[k] = true
		res.Findings = append(res.Findings, f)
	}
}
