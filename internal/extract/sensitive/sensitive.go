// Package sensitive JS icinde TIRNAKLI gecen ve adi / uzantisi hassas bir dosyaya isaret
// eden referanslari bulur: backup.zip, .env, /backup/db.sql, config/prod.yml ...
//
// Dosyanin varligi DOGRULANMAZ ve bu degerlere istek ATILMAZ (dogrulama sadece VERIFY=1).
package sensitive

import (
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/model"
)

// Ref bir hassas dosya referansi.
type Ref struct {
	Group string // env db arsiv ... dokuman-ad diger
	Value string // tirnaksiz deger
}

type group struct {
	name string
	re   *regexp.Regexp
}

// Checker hassas dosya siniflandiricisi.
type Checker struct {
	re     *regexp.Regexp // SENS_RE (nil = kapali)
	groups []group
	cand   *regexp.Regexp
}

// New SENS_RE ve gruplarla siniflandirici olusturur. sensRE == "" -> analiz kapali.
func New(sensRE string, groups []config.SensGroup) (*Checker, error) {
	c := &Checker{cand: model.MustGrep(config.SensCandRE, false)}
	if sensRE == "" {
		return c, nil
	}
	re, err := regexp.Compile(sensRE)
	if err != nil {
		return nil, err
	}
	c.re = re
	for _, g := range groups {
		c.groups = append(c.groups, group{g.Name, regexp.MustCompile(g.RE)})
	}
	return c, nil
}

// Enabled hassas dosya analizi acik mi.
func (c *Checker) Enabled() bool { return c.re != nil }

// Scan on islenmis icerikteki tirnakli adaylari siniflandirir (sira korunur, tekrar dahil).
func (c *Checker) Scan(pre []byte) []Ref {
	if c.re == nil {
		return nil
	}
	var out []Ref
	model.GrepO(c.cand, pre, func(m []byte) {
		if r, ok := c.Check(string(m)); ok {
			out = append(out, r)
		}
	})
	return out
}

var (
	reDotOnly  = regexp.MustCompile(`^\.(zip|tar|tgz|gz|7z|rar|bz2|xz|war|jar|sql|db|sqlite3?|mdb|accdb|dump|bson|bak|old|orig|backup|save|swp|tmp|pem|key|p12|pfx|jks|keystore|ppk|crt|cer|log|ya?ml|toml|ini|conf|cfg|config|properties|xlsx?|csv|docx?|pdf|odt|ods)$`)
	reAmbig    = regexp.MustCompile(`\.(key|log|config|save|old|backup|tmp|orig|db|cer|dump)$`)
	reDoubleEx = regexp.MustCompile(`\.(php[0-9]?|aspx?|jsp|js|html?|sql|json|xml|ya?ml|ini|conf|config|env|txt|py|rb|db|tar|zip|gz)\.[a-z0-9]+$`)
	reAllowNm  = regexp.MustCompile(`^(server|private|public|client|ca|cert|error|errors|access|debug|web|database|db|dump|backup|prod|production|staging|secret|secrets|credentials|master|root|ssl|tls|nginx|apache|httpd|php|mysql|redis|laravel)$`)
	reNoURI    = regexp.MustCompile(`^(data|javascript|mailto|tel|blob|about):`)
	reAbsPath  = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
	reHostPart = regexp.MustCompile(`^[a-z0-9+.-]*:?//[^/]*`)
	reUpperExt = regexp.MustCompile(`^[A-Z][A-Z0-9]*$`)
	reI18nKey  = regexp.MustCompile(`^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+$`)
	reFileExt  = regexp.MustCompile(`^(php[0-9]?|aspx?|jsp|js|html?|sql|json|xml|ya?ml|ini|conf|config|env|txt|py|rb|db|tar|zip|gz)$`)
	reLeadDots = regexp.MustCompile(`^\.\.?/`)
	reHasAlpha = regexp.MustCompile(`[A-Za-z]`)
)

// Check tek bir tirnakli adayi siniflandirir (bash sens_check).
//
// Gurultu (atilir): node_modules ici; sadece uzanti (".zip": accept listesi); data:/mailto:;
// host'tan ibaret URL; meta dosyasi modul require'i (./package.json); cok anlamli uzantilar
// (.key .log .config .save ..): ./ ile baslayan atilir, slash'siz deger sadece cift uzantili,
// adi rakam/_/- iceren ya da bilinen dosya adli ise kalir (event.key, console.log atilir).
// Sadece dokuman grubunda: yolsuz BUYUK harf uzanti (AcroPDF.PDF) ve noktali i18n anahtari
// (reports.export.pdf) atilir; yolsuz dokuman adi -> "dokuman-ad". Config grubuna dokunulmaz.
func (c *Checker) Check(quoted string) (Ref, bool) {
	if len(quoted) < 3 || quoted[len(quoted)-1] != quoted[0] {
		return Ref{}, false
	}
	v := strings.TrimSuffix(quoted[1:len(quoted)-1], `\`)
	if v == "" || len(v) > 250 || !reHasAlpha.MatchString(v) || strings.Contains(v, "*") {
		return Ref{}, false
	}
	l := model.LowerASCII(v)
	if reNoURI.MatchString(l) {
		return Ref{}, false
	}
	p := model.StripQuery(l)
	abs := false
	if reAbsPath.MatchString(p) || strings.HasPrefix(p, "//") {
		p = reHostPart.ReplaceAllString(p, "")
		if p == "" || p == "/" {
			return Ref{}, false
		}
		abs = true
	}
	if strings.Contains(p, "node_modules/") || strings.Contains(p, "bower_components/") {
		return Ref{}, false
	}
	q := p
	if !strings.HasPrefix(q, "/") {
		q = "/" + q
	}
	if !c.re.MatchString(q) {
		return Ref{}, false
	}
	g := "diger"
	for _, gr := range c.groups {
		if gr.re.MatchString(q) {
			g = gr.name
			break
		}
	}
	b := q[strings.LastIndex(q, "/")+1:]
	if reDotOnly.MatchString(b) {
		return Ref{}, false
	}
	rel := reLeadDots.MatchString(p)
	if g == "meta" {
		x := p
		for reLeadDots.MatchString(x) {
			x = reLeadDots.ReplaceAllString(x, "")
		}
		if !abs && !strings.HasPrefix(p, "/") && !strings.Contains(x, "/") {
			return Ref{}, false
		}
	}
	if reAmbig.MatchString(b) && g != "env" && g != "repo" {
		if rel {
			return Ref{}, false
		}
		if !abs && !strings.Contains(p, "/") {
			st := b[:strings.LastIndex(b, ".")]
			if !(reDoubleEx.MatchString(b) || strings.ContainsAny(st, "0123456789_-") || reAllowNm.MatchString(st)) {
				return Ref{}, false
			}
		}
	}
	if !strings.Contains(v, "/") && g == "dokuman" {
		ext := v[strings.LastIndex(v, ".")+1:]
		if reUpperExt.MatchString(ext) { // ActiveX ProgID / sabit: AcroPDF.PDF
			return Ref{}, false
		}
		if reI18nKey.MatchString(v) { // yolsuz i18n anahtari: reports.export.pdf
			a := strings.Split(v, ".")
			if !reFileExt.MatchString(a[len(a)-2]) {
				return Ref{}, false
			}
		}
		g = "dokuman-ad" // yolsuz dokuman adi (Resume.doc): ornek / demo verisi olabilir
	}
	return Ref{Group: g, Value: v}, true
}
