// Package scope hedef listesinden scope uretir ve degerleri / URL'leri siniflandirir.
//
// Ilke: scope disi hosta HICBIR zaman istek atilmaz. Bu paketteki InScope / Classify
// her istekten once (indirme, yonlendirme, source map, dogrulama) kullanilir.
package scope

import (
	"bufio"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// Class bir degerin rapordaki yeri.
type Class int

const (
	API   Class = iota // rapora girer (goreli yol ya da scope ici mutlak URL)
	Cloud              // scope disi ama bulut hostu: ayri bolum
	Out                // scope disi: sadece log
)

func (c Class) String() string { return [...]string{"api", "cloud", "out"}[c] }

// CleanLines hedef satirlarini temizler: BOM, \r, bos satir, # yorum, tekrar (sira korunur).
func CleanLines(r io.Reader, seen map[string]bool, out []string) []string {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		ln := strings.TrimPrefix(sc.Text(), "\uFEFF")
		ln = strings.ReplaceAll(ln, "\r", "")
		f := strings.Fields(ln)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || seen[ln] {
			continue
		}
		seen[ln] = true
		out = append(out, ln)
	}
	return out
}

// HostOfTarget hedef satirindan sade host (bash scope_list): sema, yol, port, kullanici@,
// "*." ve sondaki nokta atilir; IPv6 [::1] koseli kalir. Bos donerse satir scope'a girmez.
func HostOfTarget(line string) string {
	s := strings.TrimLeft(line, " \t\r")
	if i := strings.IndexAny(s, " \t\r"); i >= 0 {
		s = s[:i]
	}
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	h := model.LowerASCII(s)
	h = schemeRe.ReplaceAllString(h, "")
	h = strings.TrimPrefix(h, "*.")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	h = stripPort(h)
	h = strings.TrimSuffix(h, ".")
	if h == "[]" {
		return ""
	}
	return h
}

var schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)

// stripPort "host:port" -> host; "[::1]:8080" -> "[::1]".
func stripPort(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i >= 0 {
			return h[:i+1]
		}
		return h
	}
	if i := strings.Index(h, ":"); i >= 0 {
		return h[:i]
	}
	return h
}

// Hosts hedef satirlarindan tekil, sirali (bayt sirasi) host listesi.
func Hosts(lines []string) []string {
	set := map[string]bool{}
	for _, l := range lines {
		if h := HostOfTarget(l); h != "" {
			set[h] = true
		}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// HostOf URL'den sade host (bash urlhost): sema, yol, kullanici@ ve port atilir; kucuk harf.
func HostOf(u string) string {
	h := u
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	return model.LowerASCII(stripPort(h))
}

// Scope hedef hostlari + siniflandirma ayarlari.
type Scope struct {
	hosts []string
	on    bool           // SCOPE_ONLY=1 ve host listesi bos degil
	cloud *regexp.Regexp // nil = bulut bolumu kapali
}

// New scope olusturur. scopeOnly=false: scope disi degerler de "api" sayilir (bulut yine bulut).
func New(hosts []string, scopeOnly bool, cloudRE string) (*Scope, error) {
	s := &Scope{hosts: hosts, on: scopeOnly && len(hosts) > 0}
	if cloudRE != "" {
		re, err := regexp.Compile(cloudRE)
		if err != nil {
			return nil, err
		}
		s.cloud = re
	}
	return s, nil
}

// Hosts scope'taki hostlar.
func (s *Scope) Hosts() []string { return s.hosts }

// Strict ayni host listesiyle SCOPE_ONLY=1 kopyasi (istek kararlari HER ZAMAN buna gore).
func (s *Scope) Strict() *Scope {
	c := *s
	c.on = len(s.hosts) > 0
	return &c
}

var (
	absRe       = regexp.MustCompile(`^((https?|wss?):)?//`)
	bareHostRe  = regexp.MustCompile(`^[-.]?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z]+/`)
	tldListRe   = regexp.MustCompile(`^(com|net|org|gov|edu|mil|int|info|biz|io|co|app|dev|cloud|site|online|xyz|tech|store|shop|blog|news|live|ly|gl|me|tv|cc|ai)$`)
	tldFileRe   = regexp.MustCompile(`^([mc]?jsx?|tsx?|php[0-9]?|json|html?|xhtml|aspx?|ashx|asmx|axd|svc|jspx?|do|action|cgi|pl|py|rb|cfm|xml|txt|css|s[ac]ss|less|map|png|jpe?g|gif|svg|webp|ico|zip|gz|tar|rar|sql|bak|old|pdf|docx?|xlsx?|csv|vue|md|ya?ml|ini|conf|config|log|env|swf|exe|dll|min|bundle|chunk|lib|core|ui|data|module|modules|component|components|service|services|controller|model|view|views|helper|utils?|common|main|app|src|dist)$`)
	twoLetterRe = regexp.MustCompile(`^[a-z][a-z]$`)
)

// Classify bir endpoint degerini siniflandirir (bash scope_filter).
//
//	goreli yol, host'u tamamen template olan URL      -> API
//	mutlak URL, host scope'taki hedef ya da alt domaini -> API
//	degilse ama CLOUD_RE'ye uyuyorsa                    -> Cloud
//	ikisi de degilse                                    -> Out (SCOPE_ONLY=0 ise API)
//
// Semasiz host + yol ("goo.gl/maps", "google.com/maps/embed") ilk parca bilinen bir TLD ile
// bitiyorsa mutlak URL sayilir; "index.php/x", "Rapor.aspx/Get" goreli kalir.
func (s *Scope) Classify(val string) Class {
	v := model.LowerASCII(val)
	if !absRe.MatchString(v) && bareHostRe.MatchString(val) {
		fs := strings.TrimLeft(val[:1], "-.") + val[1:]
		if i := strings.Index(fs, "/"); i >= 0 {
			fs = fs[:i]
		}
		tld := fs[strings.LastIndex(fs, ".")+1:]
		if (twoLetterRe.MatchString(tld) || tldListRe.MatchString(tld)) && !tldFileRe.MatchString(tld) {
			v = "//" + model.LowerASCII(val[strings.Index(val, fs):])
		}
	}
	if !absRe.MatchString(v) {
		return API
	}
	h := absRe.ReplaceAllString(v, "")
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	h = strings.TrimSuffix(stripPort(h), ".")
	// template host: tamamen ${..} ise kalir; ${sub}.x.com gibi ise son } sonrasi karsilastirilir
	if strings.Contains(h, "${") {
		h = strings.TrimPrefix(h[strings.LastIndex(h, "}")+1:], ".")
		if h == "" {
			return API
		}
	}
	if s.on && s.matchHost(h) {
		return API
	}
	if s.cloud != nil && s.cloud.MatchString(h) {
		return Cloud
	}
	if s.on {
		return Out
	}
	return API
}

// matchHost: hedefin kendisi ya da alt domaini. IP hedef (127.0.0.1, [::1]) sadece birebir.
func (s *Scope) matchHost(h string) bool {
	for _, d := range s.hosts {
		if h == d {
			return true
		}
		if !isIP(d) && len(h) > len(d) && strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

var ipRe = regexp.MustCompile(`^([0-9.]+|\[.*\])$`)

func isIP(d string) bool { return ipRe.MatchString(d) }

// InScope URL'nin host'u scope icinde mi (istek atmadan once). SCOPE_ONLY'den bagimsizdir.
// Host'u template olan URL'ler (https://${host}/x) istek icin scope disi sayilir.
func (s *Scope) InScope(u string) bool {
	if !absRe.MatchString(model.LowerASCII(u)) || strings.ContainsAny(HostOf(u), "${}") {
		return false
	}
	return s.Strict().Classify(u) == API
}

// TargetOf host'un ait oldugu en uzun scope hedefi (yoksa host'un kendisi).
func (s *Scope) TargetOf(h string) string {
	best := h
	bl := 0
	for _, d := range s.hosts {
		if (h == d || strings.HasSuffix(h, "."+d)) && len(d) > bl {
			best, bl = d, len(d)
		}
	}
	return best
}
