// Package crawl hedeflerden URL toplar (aktif crawl + pasif arsiv) ve JS URL'lerini
// 3rd-party / altyapi / vendor filtrelerinden gecirir.
//
// Crawler bir arayuzdur: uretimde katana kutuphanesi, testlerde sabit URL listesi donen
// sahte crawler (Static) kullanilir. Testler internete cikmaz.
package crawl

import (
	"context"
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/model"
)

// Crawler hedefleri gezer ve buldugu her URL'yi emit ile bildirir (emit goroutine-safe
// olmak zorunda degildir: uygulamalar cagrilari siralar).
type Crawler interface {
	Name() string
	Crawl(ctx context.Context, targets []string, emit func(url string)) error
}

// Page crawl sirasinda indirilen bir HTML sayfasi (inline script taramasi icin).
type Page struct {
	URL  string
	Body []byte
}

// PageSource sayfa govdelerini de verebilen crawler (istege bagli arayuz). fn, Crawl
// suresince emit ile ayni kurallarla (siralanmis) cagrilir.
type PageSource interface {
	OnPage(fn func(Page))
}

// Static sabit URL listesi donen sahte crawler (testler / bash fakebin/katana karsiligi).
// Pages: URL -> HTML govdesi (verilirse OnPage ile bildirilir).
type Static struct {
	URLs  []string
	Pages map[string]string
	page  func(Page)
}

// OnPage sayfa geri cagirimini ayarlar.
func (s *Static) OnPage(fn func(Page)) { s.page = fn }

// Name crawler adi.
func (s *Static) Name() string { return "static" }

// Crawl URL'leri sirayla bildirir.
func (s *Static) Crawl(ctx context.Context, _ []string, emit func(string)) error {
	for _, u := range s.URLs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		emit(u)
		if b, ok := s.Pages[u]; ok && s.page != nil {
			s.page(Page{URL: u, Body: []byte(b)})
		}
	}
	return nil
}

// Filter JS URL filtresi (bash katana awk blogu + pasif filtre).
type Filter struct {
	host, infra, vendor, vendorPath, combo *regexp.Regexp
}

// Reason bir JS URL'sinin elenme nedeni.
type Reason string

const (
	Keep       Reason = ""
	ThirdParty Reason = "3rd-party"
	Infra      Reason = "altyapi"
	Vendor     Reason = "vendor"
)

// NewFilter VENDOR_RE, VENDOR_PATH_RE, INFRA_RE ile filtre olusturur ("" = o kural kapali).
func NewFilter(c *config.Config) (*Filter, error) {
	f := &Filter{host: regexp.MustCompile(config.HostRE), combo: regexp.MustCompile(config.ComboRE)}
	var err error
	comp := func(s string) (*regexp.Regexp, error) {
		if s == "" {
			return nil, nil
		}
		return regexp.Compile(s)
	}
	if f.vendor, err = comp(c.VendorRE); err != nil {
		return nil, err
	}
	if f.vendorPath, err = comp(c.VendorPathRE); err != nil {
		return nil, err
	}
	if f.infra, err = comp(c.InfraRE); err != nil {
		return nil, err
	}
	return f, nil
}

var jsURLRe = regexp.MustCompile(`^https?://[^?]*\.(m|c)?js([?]|$)`)

// IsJS URL (fragment'siz, kucuk harf) bir .js / .mjs / .cjs URL'si mi.
func IsJS(u string) bool { return jsURLRe.MatchString(model.LowerASCII(u)) }

var schemeHostRe = regexp.MustCompile(`^https?://[^/]*`)

// Check JS URL'sini siniflandirir: 3rd-party host -> altyapi yolu -> vendor (dosya adi ya da
// yol; Moodle birlestiricileri haric).
func (f *Filter) Check(u string) Reason {
	l := model.LowerASCII(u)
	p := model.StripQuery(l)
	name := p[strings.LastIndex(p, "/")+1:]
	path := schemeHostRe.ReplaceAllString(p, "")
	switch {
	case f.host.MatchString(l):
		return ThirdParty
	case f.infra != nil && f.infra.MatchString(path):
		return Infra
	case !f.combo.MatchString(p) && ((f.vendor != nil && f.vendor.MatchString(name)) || (f.vendorPath != nil && f.vendorPath.MatchString(path))):
		return Vendor
	}
	return Keep
}

// StripFragment "#" sonrasini atar (crawl ciktisi icin).
func StripFragment(u string) string {
	if i := strings.IndexByte(u, '#'); i >= 0 {
		return u[:i]
	}
	return u
}
