// Package regex bash surumundeki "genis yakalama" cikaricisinin birebir karsiligidir:
// on isleme, endpoint adaylari (API_RE) ve import / olay baglami (grep tabanli).
//
// AST basarisiz olsa da (bozuk JS, JSON, cok buyuk dosya) bu paket HER ZAMAN calisir; AST
// sadece ustune baglam ve birlesik yol ekler. Boylece AST'nin kacirdigi hicbir sey kaybolmaz.
package regex

import (
	"bytes"
	"regexp"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/model"
)

var dataURIRe = regexp.MustCompile(`data:[A-Za-z0-9.+/-]*(;[A-Za-z0-9=.+-]*)*;base64,[A-Za-z0-9+/=]+`)

func init() { dataURIRe.Longest() }

// Preprocess endpoint / hassas dosya aramasi oncesi on isleme (secret'lar HAM dosyadan):
//   - JSON kacisli slash'lar: "https:\/\/x\/api" ve / -> /
//   - gomulu base64 (data:..;base64,.. ve >= 120 karakterlik base64 bloklari) bos stringe
//     cevrilir: icinden sahte "yol" parcalari cikmaz.
func Preprocess(src []byte) []byte {
	b := bytes.ReplaceAll(src, []byte(`\/`), []byte("/"))
	b = bytes.ReplaceAll(b, []byte(`/`), []byte("/"))
	b = bytes.ReplaceAll(b, []byte(`/`), []byte("/"))
	if bytes.Contains(b, []byte("data:")) {
		b = dataURIRe.ReplaceAll(b, nil)
	}
	return stripLongBase64(b)
}

func isB64Char(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
}

// stripLongBase64: s#[A-Za-z0-9+/]{120,}={0,2}##g (elle; regex 50 MB'ta yavas olurdu).
func stripLongBase64(b []byte) []byte {
	out := b[:0:0]
	last := 0
	for i := 0; i < len(b); {
		if !isB64Char(b[i]) {
			i++
			continue
		}
		j := i
		for j < len(b) && isB64Char(b[j]) {
			j++
		}
		if j-i >= 120 {
			k := j
			for k < len(b) && k < j+2 && b[k] == '=' {
				k++
			}
			if out == nil {
				out = make([]byte, 0, len(b))
			}
			out = append(out, b[last:i]...)
			last = k
			j = k
		}
		i = j
	}
	if out == nil {
		return b
	}
	return append(out, b[last:]...)
}

// Candidates API_RE adaylarini (bastaki / sondaki tek tirnak atilmis) sirayla dondurur.
type Candidates struct {
	re      *regexp.Regexp
	segment bool // varsayilan API_RE: eslesme kirici karakterleri asamaz -> parcala (hiz)
}

// NewCandidates API_RE ile (grep -oi) aday cikarici.
func NewCandidates(apiRE string) (*Candidates, error) {
	re, err := model.CompileGrep(apiRE, true)
	if err != nil {
		return nil, err
	}
	return &Candidates{re: re, segment: apiRE == config.DefaultAPIRE}, nil
}

// breaker: varsayilan API_RE'nin hicbir alternatifinde bulunmayan karakterler. Bir eslesme
// bunlari icermez; satiri bu karakterlerden bolup her parcada aramak grep -o ile ayni sonucu
// verir (desende ^ $ yok) ve Go regexp'in NFA maliyetini kisa parcalarla sinirlar.
var breaker = func() (t [256]bool) {
	for c := 0; c < 256; c++ {
		t[c] = true
	}
	ok := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_~.%/?=&+:@!$#{}-\"'`"
	for i := 0; i < len(ok); i++ {
		t[ok[i]] = false
	}
	return
}()

// Find on islenmis icerikteki adaylar.
func (c *Candidates) Find(pre []byte) []string {
	var out []string
	emit := func(m []byte) {
		if q := m[0]; q == '"' || q == '\'' || q == '`' {
			m = m[1:]
		}
		if n := len(m); n > 0 && (m[n-1] == '"' || m[n-1] == '\'' || m[n-1] == '`') {
			m = m[:n-1]
		}
		out = append(out, string(m))
	}
	if !c.segment {
		model.GrepO(c.re, pre, emit)
		return out
	}
	for i := 0; i < len(pre); {
		for i < len(pre) && breaker[pre[i]] {
			i++
		}
		j := i
		hit := false
		for j < len(pre) && !breaker[pre[j]] {
			if ch := pre[j]; ch == '/' || ch == '"' || ch == '\'' || ch == '`' {
				hit = true
			}
			j++
		}
		if hit && j-i >= 2 {
			for _, loc := range c.re.FindAllIndex(pre[i:j], -1) {
				if loc[1] > loc[0] {
					emit(pre[i+loc[0] : i+loc[1]])
				}
			}
		}
		i = j
	}
	return out
}

var (
	importRe = model.MustGrep("((^|[^A-Za-z0-9_$.])(from|import)|(^|[^A-Za-z0-9_$])(require|define))[[:space:]]*\\(?[[:space:]]*[\"'`][^\"'`]+[\"'`]", false)
	defArrRe = model.MustGrep(`(^|[^A-Za-z0-9_$])(define|require)[[:space:]]*\([[:space:]]*(["'][^"']*["'][[:space:]]*,[[:space:]]*)?\[[^\]]*\]`, false)
	quotedRe = model.MustGrep(`["'][^"']+["']`, false)
	eventRe  = model.MustGrep("(\\.(on|off|one|trigger|triggerHandler|addEventListener|removeEventListener|emit|\\$emit|\\$on|\\$off|\\$once|subscribe|publish|addAction|addFilter|doAction|applyFilters|removeAction|removeFilter|hasAction|hasFilter)|new[[:space:]]+(Custom)?Event)[[:space:]]*\\([[:space:]]*[\"'`][^\"'`]+[\"'`]", false)
)

// firstQuoted: ilk tirnaktan sonrasi, sondaki tirnak atilmis.
func firstQuoted(m []byte) string {
	i := bytes.IndexAny(m, "\"'`")
	if i < 0 {
		return ""
	}
	s := m[i+1:]
	if n := len(s); n > 0 && (s[n-1] == '"' || s[n-1] == '\'' || s[n-1] == '`') {
		s = s[:n-1]
	}
	return string(s)
}

// Context grep tabanli baglam: import/require/define argumanlari ve olay / hook adlari.
func Context(pre []byte) (imports, events map[string]bool) {
	imports, events = map[string]bool{}, map[string]bool{}
	model.GrepO(importRe, pre, func(m []byte) { imports[firstQuoted(m)] = true })
	model.GrepO(defArrRe, pre, func(m []byte) {
		arr := m[bytes.IndexByte(m, '[')+1:]
		for _, loc := range quotedRe.FindAllIndex(arr, -1) {
			q := arr[loc[0]:loc[1]]
			imports[string(q[1:len(q)-1])] = true
		}
	})
	model.GrepO(eventRe, pre, func(m []byte) { events[firstQuoted(m)] = true })
	return imports, events
}
