package report

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strconv"

	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/verify"
)

// JSONFinding JSON raporundaki tek bulgu. Ayni bulgu (tur + kategori + deger) birden cok
// JS'ten gelirse TEK finding, sources[] her (url, hash) icin bir eleman.
type JSONFinding struct {
	Type     model.Kind     `json:"type"`
	Category string         `json:"category"`
	Level    model.Level    `json:"level"`
	Value    string         `json:"value"`
	Domain   string         `json:"domain"`
	Sources  []model.Source `json:"sources"`
	Noise    string         `json:"noise,omitempty"`
	Weak     bool           `json:"weak,omitempty"`
	Context  string         `json:"context,omitempty"`
	Verify   *VerifyJSON    `json:"verify,omitempty"`
	Map      *MapJSON       `json:"map,omitempty"`
	New      bool           `json:"new,omitempty"` // DIFF: onceki taramada yok
}

// VerifyJSON hassas dosya dogrulama alani.
type VerifyJSON struct {
	Status        string  `json:"status"`
	HTTP          *int    `json:"http,omitempty"`
	ContentType   *string `json:"content_type,omitempty"`
	ContentLength *int64  `json:"content_length,omitempty"`
	FinalURL      *string `json:"final_url,omitempty"`
	full          bool
}

// MarshalJSON VERIFY=1'de alanlar null olarak da yazilir (bash ile ayni sema).
func (v *VerifyJSON) MarshalJSON() ([]byte, error) {
	if !v.full {
		return json.Marshal(struct {
			Status string `json:"status"`
		}{v.Status})
	}
	return json.Marshal(struct {
		Status        string  `json:"status"`
		HTTP          *int    `json:"http"`
		ContentType   *string `json:"content_type"`
		ContentLength *int64  `json:"content_length"`
		FinalURL      *string `json:"final_url"`
	}{v.Status, v.HTTP, v.ContentType, v.ContentLength, v.FinalURL})
}

// MapJSON source map ozeti.
type MapJSON struct {
	Sources       int `json:"sources"`
	WithContent   int `json:"with_content"`
	VendorSkipped int `json:"vendor_skipped"`
}

type fkey struct {
	kind     model.Kind
	cat, val string
}

func buildJSON(in *Input, groups []*Group) []JSONFinding {
	// hash -> satirlar (url, via); (url, hash) tekil
	rowsOf := map[string][]Row{}
	seenRow := map[[2]string]bool{}
	viaOf := map[string]string{}
	for _, r := range in.Rows {
		if k := [2]string{r.Hash, r.URL}; !seenRow[k] {
			seenRow[k] = true
			rowsOf[r.Hash] = append(rowsOf[r.Hash], r)
		}
		if _, ok := viaOf[r.URL]; !ok {
			viaOf[r.URL] = r.Via
		}
	}
	best := bestVerify(in.Verify)

	type acc struct {
		f      JSONFinding
		hashes []string
		hseen  map[string]bool
	}
	var order []*acc
	idx := map[fkey]*acc{}
	for _, g := range groups {
		for _, h := range g.Hashes {
			for _, f := range in.Results[h] {
				k := fkey{f.Kind, "", f.Value}
				lvl := f.Level
				switch f.Kind {
				case model.KindSecret, model.KindSensitive:
					k.cat = f.Category
				}
				if f.Kind == model.KindSensitive {
					lvl = model.LevelInfo
					if r, ok := best[gv{f.Category, f.Value}]; ok {
						switch r.Status {
						case verify.StVerified:
							lvl = model.LevelHigh
						case verify.StReachable:
							lvl = model.LevelMedium
						}
					}
				}
				a := idx[k]
				if a == nil {
					a = &acc{f: JSONFinding{Type: f.Kind, Category: f.Category, Level: lvl, Value: f.Value,
						Domain: g.Domain, Noise: f.Noise, Weak: f.Weak, Context: f.Context}, hseen: map[string]bool{}}
					idx[k] = a
					order = append(order, a)
				} else {
					// bir yerde gercekse gurultu / zayif DEGIL; seviye: gurultusuz once, sonra en yuksek
					if f.Noise == "" && a.f.Noise != "" {
						a.f.Noise, a.f.Level = "", lvl
					} else if lvl.Rank() < a.f.Level.Rank() && (f.Noise == "" || a.f.Noise != "") {
						a.f.Level = lvl
					}
					if !f.Weak {
						a.f.Weak = false
					}
					// baglam onceligi: istek > rota > digerleri
					if f.Context == model.CtxRequest || a.f.Context == "" ||
						(f.Context == model.CtxRoute && a.f.Context != model.CtxRequest) {
						a.f.Context = f.Context
					}
				}
				if !a.hseen[h] {
					a.hseen[h] = true
					a.hashes = append(a.hashes, h)
				}
			}
		}
	}
	var out []JSONFinding
	for _, kind := range model.KindOrder {
		for rank := 1; rank <= 4; rank++ {
			for _, a := range order {
				if a.f.Type != kind || a.f.Level.Rank() != rank {
					continue
				}
				f := a.f
				seen := map[[2]string]bool{}
				for _, h := range a.hashes {
					for _, r := range rowsOf[h] {
						if k := [2]string{r.URL, h}; !seen[k] {
							seen[k] = true
							f.Sources = append(f.Sources, sourceOf(r))
						}
					}
				}
				f.New = in.Known != nil && f.Noise == "" && !in.Known[DiffKey(f.Type, f.Category, f.Value)]
				if f.Type == model.KindSensitive {
					f.Verify = &VerifyJSON{Status: verify.StRef}
					if r, ok := best[gv{f.Category, f.Value}]; ok && in.VerifyOn {
						f.Verify = verifyJSON(r)
					}
				}
				out = append(out, f)
			}
		}
	}
	maps := append([]MapInfo(nil), in.Maps...)
	sortMaps(maps)
	for _, m := range maps {
		src := model.Source{URL: m.JSURL, Hash: m.JSHash, Via: viaOf[m.JSURL]}
		out = append(out, JSONFinding{Type: model.KindSourceMap, Category: m.Kind, Level: model.LevelMedium, Value: m.URL,
			Domain: hostPort(m.JSURL), Sources: []model.Source{src},
			Map: &MapJSON{Sources: m.N, WithContent: m.WithContent, VendorSkipped: m.Vendor},
			New: in.Known != nil && !in.Known[DiffKey(model.KindSourceMap, "", m.URL)]})
	}
	return out
}

func sourceOf(r Row) model.Source {
	if r.Via == model.ViaMap {
		if m, p, ok := SplitMapURL(r.URL); ok {
			return model.Source{URL: m, Hash: r.Hash, Via: model.ViaMap, MapSource: p}
		}
	}
	return model.Source{URL: r.URL, Hash: r.Hash, Via: r.Via}
}

func verifyJSON(r VerifyRow) *VerifyJSON {
	v := &VerifyJSON{Status: r.Status, full: true}
	if n, err := strconv.Atoi(r.HTTP); err == nil {
		v.HTTP = &n
	}
	if r.ContentType != "-" && r.ContentType != "" {
		s := r.ContentType
		v.ContentType = &s
	}
	if n, err := strconv.ParseInt(r.Length, 10, 64); err == nil {
		v.ContentLength = &n
	}
	if r.FinalURL != "-" && r.FinalURL != "" {
		s := r.FinalURL
		v.FinalURL = &s
	}
	return v
}

var hostPortRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)`)

func hostPort(u string) string {
	if m := hostPortRe.FindStringSubmatch(u); m != nil {
		return m[1]
	}
	return u
}

func sortMaps(m []MapInfo) {
	for i := 1; i < len(m); i++ {
		for j := i; j > 0 && m[j].URL < m[j-1].URL; j-- {
			m[j], m[j-1] = m[j-1], m[j]
		}
	}
}

// Summary JSON "summary" alani (sayilar metin raporla ayni kaynaktan).
type Summary struct {
	Crawled         int            `json:"crawled"`
	JSFound         int            `json:"js_found"`
	JSDownloaded    int            `json:"js_downloaded"`
	JSUnique        int            `json:"js_unique"`
	InlineScripts   int            `json:"inline_scripts"`
	Errors          int            `json:"errors"`
	Skipped         int            `json:"skipped"`
	Endpoints       int            `json:"endpoints"`
	WebSockets      int            `json:"websockets"`
	GraphQL         int            `json:"graphql"`
	Secrets         SecretsSummary `json:"secrets"`
	Cloud           int            `json:"cloud"`
	SensitiveFiles  int            `json:"sensitive_files"`
	SourceMaps      int            `json:"source_maps"`
	EndpointsFolded int            `json:"endpoints_folded"`
	Noise           int            `json:"noise"`
	New             *int           `json:"new,omitempty"` // DIFF verildiyse: yeni bulgu sayisi
	DurationS       int            `json:"duration_s"`
}

// SecretsSummary seviye bazli secret sayilari.
type SecretsSummary struct {
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Suspicious int `json:"suspicious"`
}

// Document JSON raporunun tamami.
type Document struct {
	Tool     string        `json:"tool"`
	Version  string        `json:"version"`
	Started  string        `json:"started"`
	Finished string        `json:"finished"`
	Args     string        `json:"args"`
	Targets  []string      `json:"targets"`
	Summary  Summary       `json:"summary"`
	Findings []JSONFinding `json:"findings"`
}

// WriteJSON belgeyi yazar: ust alanlar girintili, her bulgu tek satir (grep / diff dostu).
// Tum kacislar encoding/json ile; HTML kacisi kapali (<, >, & oldugu gibi).
func WriteJSON(w io.Writer, d *Document) error {
	enc := func(v any) ([]byte, error) {
		var buf bytes.Buffer
		e := json.NewEncoder(&buf)
		e.SetEscapeHTML(false)
		if err := e.Encode(v); err != nil {
			return nil, err
		}
		return bytes.TrimRight(buf.Bytes(), "\n"), nil
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	field := func(name string, v any, last bool) error {
		j, err := enc(v)
		if err != nil {
			return err
		}
		b.WriteString(`  "` + name + `": `)
		b.Write(j)
		if !last {
			b.WriteString(",")
		}
		b.WriteString("\n")
		return nil
	}
	for _, f := range []struct {
		n string
		v any
	}{{"tool", d.Tool}, {"version", d.Version}, {"started", d.Started}, {"finished", d.Finished},
		{"args", d.Args}, {"targets", nonNil(d.Targets)}, {"summary", d.Summary}} {
		if err := field(f.n, f.v, false); err != nil {
			return err
		}
	}
	b.WriteString(`  "findings": [`)
	for i, f := range d.Findings {
		j, err := enc(f)
		if err != nil {
			return err
		}
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("\n    ")
		b.Write(j)
	}
	if len(d.Findings) > 0 {
		b.WriteString("\n  ")
	}
	b.WriteString("]\n}\n")
	_, err := w.Write(b.Bytes())
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
