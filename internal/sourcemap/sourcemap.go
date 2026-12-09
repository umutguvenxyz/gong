// Package sourcemap JS'lerin isaret ettigi source map'leri bulur, dogrular ve acar.
//
// Kesif sirasi: SourceMap / X-SourceMap yanit basligi -> dosya sonundaki
// "//# sourceMappingURL=" yorumu (son 4 KB, satir sonunda; string icindeki sahte yorum
// sayilmaz) -> gomulu data: map (istek yok) -> MAP_GUESS=1 ise <js_url>.map tahmini.
// Map'in kaynak kodlari (sourcesContent) ayri "dosya" olarak ayni analizden gecer.
package sourcemap

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/scope"
)

// Kind map referansinin nereden bulundugu (JSON "category").
const (
	KindHeader  = "baslik"
	KindComment = "yorum"
	KindInline  = "gomulu"
	KindGuess   = "tahmin"
)

// Ref bulunan bir map referansi.
type Ref struct {
	URL    string // map URL'si (gomulude "<js_url>#sourcemap")
	JSURL  string // referansi tasiyan JS (rapor URL'si)
	JSHash string
	Kind   string
	Inline []byte // gomulu map icerigi (istek gerekmez)
}

var (
	commentRe = regexp.MustCompile(`//[#@][[:space:]]*sourceMappingURL=`)
	refLineRe = regexp.MustCompile(`^//[#@][[:space:]]*sourceMappingURL=([^[:space:]"'*]+)[[:space:]]*(\*/)?[[:space:]]*$`)
	dataLnRe  = regexp.MustCompile(`^//[#@][[:space:]]*sourceMappingURL=data:[^,]*;base64,([A-Za-z0-9+/=]+)[[:space:]]*(\*/)?[[:space:]]*$`)
	dataPfxRe = regexp.MustCompile(`^//[#@][[:space:]]*sourceMappingURL=`)
)

// Discover bir JS icin map referansini arar. base: yonlendirme sonrasi son URL (goreli
// referanslar buna gore cozulur). log: "[map] ..." satirlari.
func Discover(body []byte, hdr http.Header, base, jsURL, jsHash string, guess bool, maxMap int64, log func(string)) *Ref {
	ref, kind := "", ""
	if hdr != nil {
		if v := strings.TrimSpace(hdr.Get("SourceMap")); v != "" {
			ref, kind = v, KindHeader
		} else if v := strings.TrimSpace(hdr.Get("X-SourceMap")); v != "" {
			ref, kind = v, KindHeader
		}
	}
	if ref == "" {
		locs := commentRe.FindAllIndex(body, -1)
		if n := len(locs); n > 0 {
			off := locs[n-1][0]
			line := body[off:]
			if i := bytes.IndexByte(line, '\n'); i >= 0 {
				line = line[:i]
			}
			head := line
			if len(head) > 80 {
				head = head[:80]
			}
			if bytes.HasPrefix(dataPfxRe.ReplaceAll(head, nil), []byte("data:")) {
				return inline(line, jsURL, jsHash, maxMap, log)
			}
			if off >= len(body)-4096 {
				if m := refLineRe.FindSubmatch(line); m != nil {
					ref, kind = string(m[1]), KindComment
				}
			}
		}
	}
	if ref == "" && guess {
		ref, kind = model.StripQuery(base)+".map", KindGuess
	}
	if ref == "" {
		return nil
	}
	mu := scope.Join(base, ref)
	if mu == "" {
		log(fmt.Sprintf("    [map] ATLA  cozulemeyen referans: %s   %s", ref, jsURL))
		return nil
	}
	log(fmt.Sprintf("    [map] bulundu (%s)  %s   %s", kind, mu, jsURL))
	return &Ref{URL: mu, JSURL: jsURL, JSHash: jsHash, Kind: kind}
}

// inline gomulu base64 map'i cozer (satir sonunda olmali; ;base64 sart).
func inline(line []byte, jsURL, jsHash string, maxMap int64, log func(string)) *Ref {
	m := dataLnRe.FindSubmatch(line)
	if m == nil || len(m[1]) == 0 {
		log("    [map] ATLA  gomulu map okunamadi (base64 degil / bicim bozuk)   " + jsURL)
		return nil
	}
	n := len(m[1])
	if int64(n)*3/4 > maxMap {
		log(fmt.Sprintf("    [map] ATLA  gomulu map cok buyuk (>%dB)   %s", maxMap, jsURL))
		return nil
	}
	dec, err := base64.StdEncoding.DecodeString(string(m[1]))
	if err != nil {
		dec, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(string(m[1]), "="))
	}
	if err != nil || len(dec) == 0 {
		log("    [map] ATLA  gomulu map base64 cozulemedi   " + jsURL)
		return nil
	}
	log(fmt.Sprintf("    [map] bulundu (gomulu)  %dB base64   %s", n+1, jsURL))
	return &Ref{URL: jsURL + "#sourcemap", JSURL: jsURL, JSHash: jsHash, Kind: KindInline, Inline: dec}
}

// Source map'teki tek kaynak.
type Source struct {
	Raw     string // ham yol (webpack:///./src/x.ts)
	Display string // gosterim yolu (src/x.ts)
	Content []byte // nil = icerik yok
	Vendor  bool   // MAP_SKIP_VENDOR ile atlandi
}

// Parse map'i dogrular (JSON nesnesi + "version" + "mappings") ve kaynaklari acar.
// ok=false: gecersiz map.
func Parse(b []byte, skipVendor bool) (srcs []Source, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || m == nil {
		return nil, false
	}
	if _, v := m["version"]; !v {
		return nil, false
	}
	if _, v := m["mappings"]; !v {
		return nil, false
	}
	var sources []json.RawMessage
	var contents []json.RawMessage
	_ = json.Unmarshal(m["sources"], &sources)
	_ = json.Unmarshal(m["sourcesContent"], &contents)
	for i, raw := range sources {
		s := Source{Raw: rawString(raw)}
		s.Raw = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(s.Raw)
		s.Display = displayPath(s.Raw)
		if i < len(contents) {
			var c string
			if json.Unmarshal(contents[i], &c) == nil && bytes.HasPrefix(bytes.TrimSpace(contents[i]), []byte(`"`)) {
				s.Content = []byte(c)
			}
		}
		if skipVendor && IsVendor(s.Raw) {
			s.Vendor, s.Content = true, nil
		}
		srcs = append(srcs, s)
	}
	return srcs, true
}

// rawString JSON degerini yol dizgesine cevirir (string degilse JSON metni; null -> "null").
func rawString(r json.RawMessage) string {
	var s string
	if json.Unmarshal(r, &s) == nil {
		return s
	}
	return string(bytes.TrimSpace(r))
}

var schemeHostRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/]*/`)

// displayPath webpack:///./src/x.ts, webpack://app/./src/x.ts -> src/x.ts
func displayPath(raw string) string {
	d := schemeHostRe.ReplaceAllString(raw, "")
	for strings.HasPrefix(d, "./") {
		d = d[2:]
	}
	if d == "" {
		return raw
	}
	return d
}

// IsVendor MAP_SKIP_VENDOR=1'de atlanan kaynak: node_modules/, webpack/bootstrap,
// webpack/runtime/, (webpack)/, "external ..", "ignored|..", stil dosyalari.
func IsVendor(raw string) bool {
	switch {
	case strings.Contains(raw, "node_modules/"), strings.Contains(raw, "webpack/bootstrap"),
		strings.Contains(raw, "(webpack)/"), strings.Contains(raw, "webpack/runtime/"),
		strings.HasPrefix(raw, "external "), strings.HasPrefix(raw, "ignored|"):
		return true
	}
	for _, ext := range []string{".css", ".scss", ".sass", ".less"} {
		if strings.HasSuffix(raw, ext) {
			return true
		}
	}
	for _, ext := range []string{".css?", ".scss?", ".less?"} {
		if strings.Contains(raw, ext) {
			return true
		}
	}
	return false
}
