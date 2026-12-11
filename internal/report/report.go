package report

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/scope"
	"github.com/umutguvenxyz/gong/internal/verify"
)

// MapInfo acilan bir source map'in ozeti (rapor bolum 5).
type MapInfo struct {
	URL, JSURL, JSHash, Kind string
	N, WithContent, Vendor   int
	Sources                  []MapSource
}

// MapSource map'teki kaynak yolu ve durumu: 'c' icerikli, 'v' vendor (atlandi), '-' icerik yok.
type MapSource struct {
	Path string
	Flag byte
}

// VerifyRow bir hassas referansin dogrulama sonucu (deger bazli).
type VerifyRow struct {
	Group, Value, AbsURL string
	verify.Outcome
}

// Input raporun ham verisi.
type Input struct {
	Rows       []Row
	Results    map[string][]model.Finding // hash -> dosya bulgulari
	Scope      *scope.Scope
	Maps       []MapInfo
	VerifyOn   bool
	Verify     []VerifyRow
	Gurultu    bool
	KatlaEsik  int
	KatlaOrnek int
	// Known onceki taramanin bulgu anahtarlari (DiffKey); nil = fark modu kapali.
	Known map[string]bool
}

// DiffKey iki tarama arasinda ayni bulguyu tanimlayan anahtar (JSON'daki tekillestirmeyle
// ayni: secret ve hassas dosyada kategori de anahtarin parcasi).
func DiffKey(k model.Kind, cat, val string) string {
	switch k {
	case model.KindSecret, model.KindSensitive:
		return string(k) + "|" + cat + "|" + val
	}
	return string(k) + "||" + val
}

// isNew fark modunda bulgu onceki taramada yok mu.
func (in *Input) isNew(f model.Finding) bool {
	return in.Known != nil && f.Noise == "" && !in.Known[DiffKey(f.Kind, f.Category, f.Value)]
}

const newTag = "[yeni] "

// Counts rapordan (tekillestirilmis) ozet sayilari; metin ve JSON ayni degerleri kullanir.
// Sayimlar GURULTU'dan bagimsizdir.
type Counts struct {
	Hit, API, WS, Folded, Noise int
	High, Medium, Suspicious    int
	Cloud, Sensitive            int
	Maps, MapSources            int
	GraphQL                     int
	New                         int // fark modunda onceki taramada olmayan (gurultusuz) bulgu
}

// Secrets toplam (gurultusuz) secret sayisi.
func (c Counts) Secrets() int { return c.High + c.Medium + c.Suspicious }

// Built raporun hazir bolumleri.
type Built struct {
	Secrets   []string // bolum 1 satirlari
	Endpoints string   // bolum 2 (domain / blok / satir)
	Cloud     []string // bolum 3
	Sensitive string   // bolum 4
	SourceMap string   // bolum 5
	GraphQL   []string // bolum 6
	Counts    Counts
	Findings  []JSONFinding
	Log       []string // -l log'una gidecek satirlar
}

// Build tum bolumleri ve JSON bulgularini uretir.
func Build(in *Input) *Built {
	b := &Built{}
	logf := func(s string) { b.Log = append(b.Log, s) }
	groups := BuildGroups(in.Rows, logf)
	b.endpoints(in, groups)
	b.secrets(in, groups)
	b.cloud(in, groups)
	b.sensitive(in, groups)
	b.sourceMaps(in, logf)
	b.graphQL(in, groups)
	b.Findings = buildJSON(in, groups)
	for _, f := range b.Findings {
		if f.New {
			b.Counts.New++
		}
	}
	return b
}

// --- bolum 2: endpoint'ler ----------------------------------------------------------------

type dv struct{ dom, v string }

var (
	foldHotRe  = regexp.MustCompile(`/(admin|api|rest|rpc|ajax|graphql|v[0-9]+|oauth2?|login|logout|download|swagger|actuator|service|services|handler|controller|upload|export|import|backup|config|debug|internal|auth|token|user|users|pass|password|secret|key|private|test|dev|staging)/`)
	foldExtRe  = regexp.MustCompile(`\.(php[0-9]?|aspx?|ashx|asmx|axd|svc|jspx?|do|action|cgi|pl|py|rb|cfm|xml)$`)
	foldLeadRe = regexp.MustCompile(`^(\.\.?/)+|^/`)
	foldLangRe = regexp.MustCompile(`^((locales?|i18n|lang|langs|translations?)/)?[a-z][a-z]([-_][A-Za-z][A-Za-z]+)?/[^/]+\.json$`)
	foldLangSf = regexp.MustCompile(`[a-z][a-z]([-_][A-Za-z][A-Za-z]+)?/[^/]+\.json$`)
	foldExtOf  = regexp.MustCompile(`\.[A-Za-z0-9]+$`)
)

// foldKey katlama kalibi: "Gviews/**/*.html", "L./{lang}/*.json"; "" = katlanmaz (query'li,
// mutlak, template, sicak segmentli, sunucu uzantili degerler).
func foldKey(v string) string {
	p := model.StripQuery(v)
	if p != v || model.IsAbsURL(v) || strings.Contains(v, "${") || strings.Contains(v, "{{") {
		return ""
	}
	s := strings.NewReplacer("_", "/", ".", "/", "-", "/").Replace("/" + model.LowerASCII(p) + "/")
	if foldHotRe.MatchString(s) || foldExtRe.MatchString(p) {
		return ""
	}
	q, lead := p, ""
	if loc := foldLeadRe.FindStringIndex(q); loc != nil {
		lead, q = q[:loc[1]], q[loc[1]:]
	}
	if foldLangRe.MatchString(q) {
		loc := foldLangSf.FindStringIndex(q)
		return "L" + lead + q[:loc[0]] + "{lang}/*.json"
	}
	a := strings.Split(q, "/")
	if len(a) < 2 || a[0] == "" {
		return ""
	}
	e := a[len(a)-1]
	if foldExtOf.MatchString(e) {
		e = "*." + e[strings.LastIndex(e, ".")+1:]
	} else {
		e = "*"
	}
	return "G" + lead + a[0] + "/**/" + e
}

func isEndpoint(f model.Finding) bool {
	return f.Kind == model.KindEndpoint || f.Kind == model.KindWebSocket
}

func (b *Built) endpoints(in *Input, groups []*Group) {
	var out strings.Builder
	real := map[dv]bool{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				if isEndpoint(f) && f.Noise == "" {
					real[dv{g.Domain, f.Value}] = true
				}
			}
		}
	}
	printed := map[dv]bool{}
	noiseSeen := map[dv]bool{}
	prev := ""
	c := &b.Counts
	for _, g := range groups {
		type item struct {
			v, tag string
			ws     bool
			req    bool
			route  bool
			noise  bool
			isNew  bool
		}
		var items []*item
		inBlock := map[string]*item{}
		hit := false
		for _, h := range g.Hashes {
			fs := in.Results[h]
			if len(fs) > 0 {
				hit = true
			}
			for _, f := range fs {
				if !isEndpoint(f) {
					continue
				}
				key := dv{g.Domain, f.Value}
				tag := ""
				if f.Noise != "" {
					if real[key] { // baska yerde gercek -> orada yazilir
						continue
					}
					if !noiseSeen[key] {
						noiseSeen[key] = true
						c.Noise++
					}
					if !in.Gurultu {
						continue
					}
					tag = "[gurultu:" + f.Noise + "] "
				} else if f.Weak {
					tag = "[zayif] "
				}
				if it, ok := inBlock[f.Value]; ok {
					if in.isNew(f) {
						it.isNew = true
					}
					if f.Context == model.CtxRequest && f.Noise == "" {
						it.req = true
					}
					if f.Context == model.CtxRoute && f.Noise == "" {
						it.route = true
					}
					continue
				}
				if printed[key] { // domain icinde zaten yazildi
					inBlock[f.Value] = &item{}
					if f.Noise == "" {
						c.Folded++
					}
					continue
				}
				it := &item{v: f.Value, tag: tag, ws: f.Kind == model.KindWebSocket, noise: f.Noise != "",
					req: f.Context == model.CtxRequest && f.Noise == "", route: f.Context == model.CtxRoute && f.Noise == "", isNew: in.isNew(f)}
				inBlock[f.Value] = it
				items = append(items, it)
			}
		}
		if hit {
			c.Hit++
		}
		if len(items) == 0 {
			continue
		}
		// AST "request" baglamli degerler blogun en ustunde, sonra rotalar (bilincli fark; bkz. README)
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].req != items[j].req {
				return items[i].req
			}
			if items[i].route != items[j].route {
				return items[i].route
			}
			return items[i].v < items[j].v
		})
		keys := make([]string, len(items))
		kc := map[string]int{}
		if in.KatlaEsik > 0 {
			for i, it := range items {
				if it.noise || it.req || it.route {
					continue
				}
				if k := foldKey(it.v); k != "" {
					keys[i] = k
					kc[k]++
				}
			}
		}
		if g.Domain != prev {
			fmt.Fprintf(&out, "\n===== %s =====\n", g.Domain)
			prev = g.Domain
		}
		note := ""
		if g.Others > 0 {
			note = fmt.Sprintf("  (+%d URL: ayni icerik / varyant, bkz. log)", g.Others)
		}
		fmt.Fprintf(&out, "\n[%s]%s\n", g.Display, note)
		shown := map[string]int{}
		var foldOrder []string
		for i, it := range items {
			printed[dv{g.Domain, it.v}] = true
			if k := keys[i]; k != "" {
				lim := in.KatlaEsik
				if k[0] == 'L' && lim > 3 {
					lim = 3
				}
				if kc[k] > lim {
					shown[k]++
					if shown[k] > in.KatlaOrnek {
						c.Folded++
						if shown[k] == in.KatlaOrnek+1 {
							foldOrder = append(foldOrder, k)
						}
						continue
					}
				}
			}
			pfx := ""
			if it.isNew {
				pfx = newTag
			}
			if it.ws {
				pfx += "[ws] "
			}
			if it.req && !it.ws { // [ws] zaten baglanti oldugunu soyler
				pfx += "[istek] "
			} else if it.route {
				pfx += "[rota] "
			}
			if !it.noise {
				c.API++
				if it.ws {
					c.WS++
				}
			}
			out.WriteString("  " + pfx + it.tag + it.v + "\n")
		}
		for _, k := range foldOrder {
			fmt.Fprintf(&out, "#   [katlandi] %s: +%d deger daha (ayni kalip; tam liste JSON)\n", k[1:], kc[k]-in.KatlaOrnek)
		}
	}
	b.Endpoints = out.String()
}

// --- bolum 1: secret'lar -------------------------------------------------------------------

func secretLine(f model.Finding) string {
	return "[" + f.Level.Turkish() + "][" + f.Category + "] " + f.Value
}

func (b *Built) secrets(in *Input, groups []*Group) {
	type agg struct {
		rank    int
		url     string
		urls    map[string]bool
		targets map[string]bool
		real    bool
		noise   string
		isNew   bool
	}
	all := map[string]*agg{}
	nsz := map[string]bool{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				if f.Kind != model.KindSecret {
					continue
				}
				line := secretLine(f)
				if f.Noise != "" {
					nsz[line] = true
					if !in.Gurultu {
						continue
					}
				}
				a := all[line]
				if a == nil {
					a = &agg{rank: f.Level.Rank(), url: g.Display, urls: map[string]bool{}, targets: map[string]bool{}}
					all[line] = a
				}
				if g.Display < a.url {
					a.url = g.Display
				}
				a.urls[g.Display] = true
				host := scope.HostOf(g.URL)
				if in.Scope != nil {
					host = in.Scope.TargetOf(host)
				}
				a.targets[host] = true
				if f.Noise == "" {
					a.real = true
				} else {
					a.noise = f.Noise
				}
				if in.isNew(f) {
					a.isNew = true
				}
			}
		}
	}
	type row struct {
		rank int
		text string
	}
	var rows []row
	for line, a := range all {
		tag := ""
		if a.isNew && a.real {
			tag = newTag
		}
		t := "  " + tag + model.PadRight(line, 55) + "  <= " + a.url
		if n := len(a.urls); n > 1 {
			t += fmt.Sprintf("  (+%d kaynak)", n-1)
		}
		if n := len(a.targets); n > 1 && strings.HasPrefix(line, "[yuksek]") {
			t += fmt.Sprintf("  [%d farkli hedefte ayni: satici JS anahtari olabilir]", n)
		}
		if !a.real {
			t += "  [gurultu:" + a.noise + "]"
		} else {
			switch a.rank {
			case 1:
				b.Counts.High++
			case 2:
				b.Counts.Medium++
			default:
				b.Counts.Suspicious++
			}
		}
		rows = append(rows, row{a.rank, t})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].rank != rows[j].rank {
			return rows[i].rank < rows[j].rank
		}
		return rows[i].text < rows[j].text
	})
	for _, r := range rows {
		b.Secrets = append(b.Secrets, r.text)
	}
	b.Counts.Noise += len(nsz)
}

// --- bolum 3: bulut ------------------------------------------------------------------------

func cloudValue(f model.Finding) string {
	if f.Category == "cloud" {
		return f.Value
	}
	return "[hassas:" + f.Category + "] " + f.Value
}

func (b *Built) cloud(in *Input, groups []*Group) {
	b.Cloud, b.Counts.Cloud = b.flatSection(in, groups, model.KindCloud, cloudValue)
}

// flatSection domain'siz duz liste bolumu (bulut, graphql): "  <deger>  <= <kaynak>".
// Gurultu (.gongignore) satirlari GURULTU=1 degilse yazilmaz ve sayilmaz. n: gurultusuz
// benzersiz satir sayisi.
func (b *Built) flatSection(in *Input, groups []*Group, k model.Kind, val func(model.Finding) string) (lines []string, n int) {
	set := map[string]bool{}
	real := map[string]bool{}
	noise := map[string]bool{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				if f.Kind != k {
					continue
				}
				v := val(f)
				if f.Noise != "" {
					noise[v] = true
					if !in.Gurultu {
						continue
					}
					v = "[gurultu:" + f.Noise + "] " + v
				} else {
					real[v] = true
					if in.isNew(f) {
						v = newTag + v
					}
				}
				set["  "+model.PadRight(v, 55)+"  <= "+g.Display] = true
			}
		}
	}
	for v := range noise {
		if !real[v] {
			b.Counts.Noise++
		}
	}
	for l := range set {
		lines = append(lines, l)
	}
	sort.Strings(lines)
	return lines, len(set) - countNoise(set)
}

func countNoise(set map[string]bool) int {
	n := 0
	for l := range set {
		if strings.HasPrefix(l, "  [gurultu:") {
			n++
		}
	}
	return n
}

// --- bolum 4: hassas dosya referanslari ----------------------------------------------------

type gv struct{ g, v string }

// bestVerify (grup, deger) basina en iyi dogrulama sonucu.
func bestVerify(rows []VerifyRow) map[gv]VerifyRow {
	best := map[gv]VerifyRow{}
	for _, r := range rows {
		k := gv{r.Group, r.Value}
		cur, ok := best[k]
		if !ok || verify.Rank(r.Status) > verify.Rank(cur.Status) ||
			(verify.Rank(r.Status) == verify.Rank(cur.Status) && cur.HTTP == "-" && r.HTTP != "-") {
			best[k] = r
		}
	}
	return best
}

func (b *Built) sensitive(in *Input, groups []*Group) {
	type agg struct {
		url   string
		urls  map[string]bool
		real  bool
		noise string
		isNew bool
	}
	all := map[gv]*agg{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				if f.Kind != model.KindSensitive {
					continue
				}
				k := gv{f.Category, f.Value}
				a := all[k]
				if a == nil {
					a = &agg{url: g.Display, urls: map[string]bool{}}
					all[k] = a
				}
				if f.Noise == "" {
					a.real = true
				} else {
					a.noise = f.Noise
				}
				if in.isNew(f) {
					a.isNew = true
				}
				if g.Display < a.url {
					a.url = g.Display
				}
				a.urls[g.Display] = true
			}
		}
	}
	order := map[string]int{}
	for i, n := range config.SensReportOrder {
		order[n] = i + 1
	}
	keys := make([]gv, 0, len(all))
	for k, a := range all {
		if !a.real {
			b.Counts.Noise++
			if !in.Gurultu {
				continue
			}
		}
		keys = append(keys, k)
	}
	rank := func(g string) int {
		if r, ok := order[g]; ok {
			return r
		}
		return 99
	}
	sort.Slice(keys, func(i, j int) bool {
		if ri, rj := rank(keys[i].g), rank(keys[j].g); ri != rj {
			return ri < rj
		}
		if keys[i].g != keys[j].g {
			return keys[i].g < keys[j].g
		}
		return keys[i].v < keys[j].v
	})
	best := bestVerify(in.Verify)
	var out strings.Builder
	prev := ""
	for _, k := range keys {
		a := all[k]
		if k.g != prev {
			fmt.Fprintf(&out, "[%s]\n", k.g)
			prev = k.g
		}
		vs := ""
		if in.VerifyOn {
			r, ok := best[k]
			switch {
			case !ok:
				vs = "  [referans]"
			case r.Status == verify.StRef:
				vs = "  [referans"
				if r.Note != "" {
					vs += ": " + r.Note
				}
				vs += "]"
			default:
				vs = "  [" + r.Status + ": " + r.HTTP + " " + r.ContentType + "]"
			}
		}
		n := ""
		if len(a.urls) > 1 {
			n = fmt.Sprintf("  [%d dosya]", len(a.urls))
		}
		tag := ""
		switch {
		case !a.real:
			tag = "[gurultu:" + a.noise + "] "
		case a.isNew:
			tag = newTag
		}
		fmt.Fprintf(&out, "  %s  <= %s%s%s\n", model.PadRight(tag+k.v, 55), a.url, n, vs)
		if a.real {
			b.Counts.Sensitive++
		}
	}
	b.Sensitive = out.String()
}

// --- bolum 5: source map -------------------------------------------------------------------

func (b *Built) sourceMaps(in *Input, logf func(string)) {
	maps := append([]MapInfo(nil), in.Maps...)
	sort.SliceStable(maps, func(i, j int) bool { return maps[i].URL < maps[j].URL })
	var out strings.Builder
	for _, m := range maps {
		label := m.URL
		if m.Kind == "gomulu" {
			label = "(gomulu data: URI)"
		}
		tag := ""
		if in.Known != nil && !in.Known[DiffKey(model.KindSourceMap, "", m.URL)] {
			tag = newTag
		}
		fmt.Fprintf(&out, "  %s[map] %s  <= %s\n", tag, label, m.JSURL)
		fmt.Fprintf(&out, "    kaynak: %d dosya (%d tanesi icerikli, %d vendor atlandi)\n", m.N, m.WithContent, m.Vendor)
		shown := 0
		for _, s := range m.Sources {
			if s.Flag != 'v' && shown < 30 {
				shown++
				suffix := ""
				if s.Flag != 'c' {
					suffix = "  (icerik yok)"
				}
				out.WriteString("    " + s.Path + suffix + "\n")
				continue
			}
			v := ""
			if s.Flag == 'v' {
				v = "  (vendor)"
			}
			logf("    [map] kaynak  " + s.Path + v + "   <= " + m.URL)
		}
		if rest := len(m.Sources) - m.Vendor - 30; rest > 0 {
			fmt.Fprintf(&out, "    (+%d kaynak yolu daha: -l log, [map] kaynak)\n", rest)
		}
		b.Counts.Maps++
		b.Counts.MapSources += m.N
	}
	b.SourceMap = out.String()
}

// --- bolum 6: GraphQL ----------------------------------------------------------------------

func (b *Built) graphQL(in *Input, groups []*Group) {
	b.GraphQL, _ = b.flatSection(in, groups, model.KindGraphQL, func(f model.Finding) string { return f.Value })
	ops := map[string]bool{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				if f.Kind == model.KindGraphQL && f.Noise == "" {
					ops[f.Value] = true
				}
			}
		}
	}
	b.Counts.GraphQL = len(ops)
}
