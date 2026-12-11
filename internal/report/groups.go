// Package report dosya basi bulgulari birlestirir ve metin (sonuc.txt) + JSON raporu
// uretir. Metin bicimi bash surumuyle aynidir (kullanici aliskanligi + testler).
package report

import (
	"regexp"
	"sort"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// Row indirilen bir icerigin kaydi (bash map.tsv): ayni hash birden cok URL'den gelebilir.
// Map kaynaginda URL "<map_url>::<kaynak_yolu>", Via "map".
type Row struct {
	Hash, URL, Via string
}

// Group ayni JS: URL varyantlari (?v=.., #.., :443/:80, host harf buyuklugu) ve ayni icerik
// (ayni hash, farkli yol/host) tek blokta birlesir (union-find).
type Group struct {
	Domain  string   // gosterim URL'sinin host[:port] kismi
	URL     string   // gosterim icin secilen URL (query'siz olan, sonra en kisa)
	Display string   // map kaynaginda "<map_url> -> <yol>"
	Hashes  []string // gruptaki icerikler (ilk gorulme sirasi)
	Others  int      // diger URL sayisi
}

var schemeHostRe = regexp.MustCompile(`^[A-Za-z]+://[^/]*`)

// normURL URL varyantlarini ayni anahtara indirir: query/fragment yok, sema+host kucuk,
// varsayilan port yok.
func normURL(u string) string {
	s := model.StripQuery(u)
	loc := schemeHostRe.FindStringIndex(s)
	if loc == nil {
		return s
	}
	h, r := model.LowerASCII(s[:loc[1]]), s[loc[1]:]
	if strings.HasPrefix(h, "https:") {
		h = strings.TrimSuffix(h, ":443")
	} else if strings.HasPrefix(h, "http:") {
		h = strings.TrimSuffix(h, ":80")
	}
	return h + r
}

// SplitMapURL "<map_url>::<yol>" -> map_url, yol (son "::" ayirir). ok=false: ayirici yok.
func SplitMapURL(u string) (string, string, bool) {
	i := strings.LastIndex(u, model.MapSep)
	if i < 0 {
		return u, "", false
	}
	return u[:i], u[i+len(model.MapSep):], true
}

// BuildGroups satirlari gruplar; logf: "[rapor] ayni icerik/varyant" satirlari.
func BuildGroups(rows []Row, logf func(string)) []*Group {
	parent := map[string]string{}
	find := func(x string) string {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	add := func(x string) {
		if _, ok := parent[x]; !ok {
			parent[x] = x
		}
	}
	isMap := map[string]bool{}
	isInline := map[string]bool{}
	type pair struct{ h, u string }
	var pairs []pair
	seen := map[pair]bool{}
	for _, r := range rows {
		if r.Hash == "" || r.URL == "" {
			continue
		}
		u := r.URL
		switch r.Via {
		case model.ViaMap:
			isMap[u] = true
		case model.ViaInline: // sayfanin tum inline bloklari tek sayfa URL'si (#inline-N JSON'da kalir)
			if i := strings.IndexByte(u, '#'); i >= 0 {
				u = u[:i]
			}
			isInline[u] = true
		}
		kh := "h " + r.Hash
		ku := "u " + normURL(u)
		if r.Via == model.ViaMap {
			ku = "u " + u
		}
		add(kh)
		add(ku)
		if a, b := find(kh), find(ku); a != b {
			parent[b] = a
		}
		if p := (pair{r.Hash, u}); !seen[p] {
			seen[p] = true
			pairs = append(pairs, p)
		}
	}
	better := func(a, b string) bool {
		if isMap[a] != isMap[b] {
			return !isMap[a]
		}
		if isInline[a] != isInline[b] { // ayni icerik hem JS hem inline: JS URL'si gosterilir
			return !isInline[a]
		}
		qa, qb := strings.ContainsAny(a, "?#"), strings.ContainsAny(b, "?#")
		if qa != qb {
			return qb
		}
		if len(a) != len(b) {
			return len(a) < len(b)
		}
		return a < b
	}
	disp := func(u string) string {
		if isInline[u] {
			return u + " (inline)"
		}
		if !isMap[u] {
			return u
		}
		m, p, _ := SplitMapURL(u)
		return m + " -> " + p
	}
	groups := map[string]*Group{}
	var order []string
	gh, gu := map[pair]bool{}, map[pair]bool{}
	for _, p := range pairs {
		r := find("h " + p.h)
		g := groups[r]
		if g == nil {
			g = &Group{URL: p.u}
			groups[r] = g
			order = append(order, r)
		}
		if k := (pair{r, p.h}); !gh[k] {
			gh[k] = true
			g.Hashes = append(g.Hashes, p.h)
		}
		if k := (pair{r, p.u}); !gu[k] {
			gu[k] = true
			g.Others++
			if better(p.u, g.URL) {
				g.URL = p.u
			}
		}
	}
	out := make([]*Group, 0, len(groups))
	for _, r := range order {
		g := groups[r]
		g.Others--
		parts := strings.SplitN(g.URL, "/", 4)
		if len(parts) >= 3 {
			g.Domain = parts[2]
		}
		g.Display = disp(g.URL)
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return out[i].URL < out[j].URL
	})
	if logf != nil {
		logged := map[string]bool{}
		for _, p := range pairs {
			g := groups[find("h "+p.h)]
			if p.u != g.URL && !logged[p.u] {
				logged[p.u] = true
				logf("    [rapor] ayni icerik/varyant: " + disp(p.u) + "  ->  " + g.Display)
			}
		}
	}
	return out
}
