// Package noise gong'un TUM gurultu kurallarini tek yerde toplar.
//
// Uc tur kural vardir:
//
//   - Eleme (Drop): STRICT=1'de degeri tamamen atar (URL olmayan yapisal cop: modul id,
//     paket yolu, sablon, ikon id ...). Sadece "kesinlikle endpoint degil" denebilen
//     sekillere uygulanir.
//   - Etiket (Label): degeri SILMEZ, asagi iter: metin raporda gizlenir, JSON'da
//     "noise": "<kural>" ile kalir (ilke 1: dogru bulguyu asla kaybetme).
//   - Secret sert reddi: deger hicbir kosulda secret olamaz (yer tutucu, URL, sablon ...).
//
// Her kural adlandirilmis, belgelenmis ayri bir fonksiyondur ve bir tabloya kayitlidir;
// rapor / JSON'daki kural adlari bu tablolardan gelir. Kurallar siteye OZEL olamaz
// (ilke 2) ve su degerlere HIC uygulanmaz (ilke 4): ?/=/& iceren, sunucu uzantili
// (.php .aspx ...), sicak segmentli (api/admin/auth ...) degerler ve mutlak URL'ler.
package noise

import (
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// EPValue bir endpoint degerinin kurallarin kullandigi hazir hesaplanmis halleri.
type EPValue struct {
	V   string // ham deger
	P   string // query / fragment'siz
	Q   string // P'nin bastaki ./ ../ atilmis hali (webpack baglam anahtari)
	Dot bool   // P ./ ya da ../ ile basliyor
	Rel bool   // goreli: /, ., $, {, sema: ile BASLAMIYOR (a/b, x.php)
}

// FileCtx ayni JS dosyasinin degerlerinden cikan baglam (kurallar dosya basina calisir).
type FileCtx struct {
	Moodle bool // dosyada Moodle/Drupal AMD modulu var (core/x gibi genel kokler o zaman atilir)
	NReq   int  // dosyadaki farkli "./x/y" require yolu sayisi (>= 3: paketlenmis modul agaci)
	ns     *regexp.Regexp
}

// DropRule bir eleme kurali.
type DropRule struct {
	Name  string
	Doc   string
	Match func(e *EPValue, c *FileCtx) bool
}

var (
	reMoodleFrank   = regexp.MustCompile(`^(core|mod|block|tool|theme|local|qtype|qbehaviour|qformat|qbank|gradingform|gradereport|gradeexport|gradeimport|assignsubmission|assignfeedback|atto|tiny|enrol|availability|quizaccess|customfield|paygw|profilefield|contenttype|h5plib|ltiservice|ltisource|logstore|cachestore|dataformat|fileconverter|mlbackend|booktool|datafield|workshopform|workshopallocation|workshopeval|forumreport|scormreport|coursereport|aiprovider|aiplacement|smsgateway|bbbext)_[a-z0-9_]+/[A-Za-z0-9_.-]`)
	reMoodleGeneric = regexp.MustCompile(`^((message|report|media|format|filter|editor|quiz|search|repository|portfolio|plagiarism|antivirus|communication|webservice)_[a-z0-9_]+|core)/[A-Za-z0-9_.-]`)
	reMoodleCore    = regexp.MustCompile(`^core/(templates|str|notification|modal_factory|modal_events|pending|log|url|config|yui|first|fragment|custom_interaction_events|loadingicon|toast|localstorage|key_codes|paged_content_factory|form-autocomplete|once|drupal|drupalSettings)$`)
	reDrupal        = regexp.MustCompile(`^[a-z0-9_]+/drupal(\.[A-Za-z0-9._-]+|Settings)?$`)
	reRequirePath   = regexp.MustCompile(`^\.\.?/[a-z][A-Za-z0-9_.-]*(/[A-Za-z0-9_./-]*)?[A-Za-z0-9]$`)
	reLeadDots      = regexp.MustCompile(`^(\.\.?/)+`)
	reTemplatePart  = regexp.MustCompile(`\$?\{[^}]*\}`)
	reTwoAlnum      = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9]`)
	reProtectedExt  = regexp.MustCompile(`\.(php[0-9]?|aspx?|ashx|asmx|axd|svc|jsp|jspx|do|action|cgi|pl|py|rb|cfm|json|xml|jnlp|graphql|gql|txt|csv|swf)$`)
	reRelStart      = regexp.MustCompile(`^(/|\.|\$|\{|[A-Za-z][A-Za-z0-9+.-]*:)`)
)

func rx(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// preDropRules: mutlak URL / korunan deger kontrolunden ONCE uygulanir (her degere).
var preDropRules = []DropRule{
	{"sadece-sablon", "sadece template parcalarindan ibaret: ${t}/${e}, {prefix}/{entityName}", func(e *EPValue, _ *FileCtx) bool {
		return !reTwoAlnum.MatchString(reTemplatePart.ReplaceAllString(e.V, ""))
	}},
	{"base64-blob", "base64 / font blobu (pdf.js gomulu font vb.; arada bosluk olabilir)", func(e *EPValue, _ *FileCtx) bool {
		return len(e.V) >= 40 && !strings.HasPrefix(e.V, "/") && rxB64Blob.MatchString(e.V)
	}},
	{"cumle-parcasi", "etiket / cumle parcasi: \"Firma/Marka:\", \"/4.0/deed.\" (yol nokta/iki nokta ile bitmez)", func(e *EPValue, _ *FileCtx) bool {
		return !strings.ContainsAny(e.V, "?=") && (strings.HasSuffix(e.V, ".") || strings.HasSuffix(e.V, ":"))
	}},
	{"tarih-formati", "tarih formati: n/j/Y, d/m/Y/H", func(e *EPValue, _ *FileCtx) bool { return rxDateLetters.MatchString(e.V) }},
}

var (
	rxB64Blob     = rx(`^[A-Za-z0-9+/= ]+$`)
	rxDateLetters = rx(`^[A-Za-z](/[A-Za-z])+$`)
)

// relDropRules: sadece goreli (a/b) ya da ./ ../ ile baslayan degerlere.
var relDropRules = []DropRule{
	{"requirejs-eklenti", "requirejs eklenti idsi: text!x.html, css!x, i18n!nls/x, domReady!", func(e *EPValue, _ *FileCtx) bool { return rxReqPlugin.MatchString(e.Q) }},
	{"kaynak-takma-adi", "kaynak takma adi (Vue/Nuxt/Vite): @/components/X, ~/plugins/x", func(e *EPValue, _ *FileCtx) bool { return rxAlias.MatchString(e.Q) }},
	{"npm-scoped", "npm scoped paket: @angular/core, @babel/runtime/helpers/x", func(e *EPValue, _ *FileCtx) bool { return rxScoped.MatchString(e.Q) }},
	{"surumlu-paket", "surumlu paket yolu: react-dom@18.2.0/umd/x", func(e *EPValue, _ *FileCtx) bool { return rxVersioned.MatchString(e.Q) }},
	{"modul-ad-alani", "bilinen kutuphane ad alani (MODULE_NS_RE): dojo/x, sap/m/Button, next/router", func(e *EPValue, c *FileCtx) bool {
		return c.ns != nil && strings.Contains(e.Q, "/") && c.ns.MatchString(e.Q)
	}},
	{"moodle-modul", "Moodle AMD modul / sablon adi (frankenstyle); core/x sadece Moodle/Drupal dosyasinda", func(e *EPValue, c *FileCtx) bool {
		return reMoodleFrank.MatchString(e.Q) || (c.Moodle && reMoodleGeneric.MatchString(e.Q))
	}},
	{"magento-modul", "Magento Vendor_Module/js|template|web/..: Magento_Ui/js/x", func(e *EPValue, _ *FileCtx) bool { return rxMagento.MatchString(e.Q) }},
	{"paket-derleme", "paket ici derleme klasoru: pkg/dist/x, pkg/esm/x, x/umd/y, node_modules", func(e *EPValue, _ *FileCtx) bool { return rxBuildDir.MatchString(e.Q) }},
	{"drupal-kutuphane", "Drupal kutuphane adi: core/drupal, system/drupal.system, views/views.ajax", func(e *EPValue, _ *FileCtx) bool {
		return reDrupal.MatchString(e.Q) || rxDrupalAjax.MatchString(e.Q)
	}},
	{"dil-paketi", "dil paketi: ./locale/tr, locales/en-US, nls/tr, i18n/zh_CN", func(e *EPValue, _ *FileCtx) bool { return rxLocale.MatchString(e.Q) }},
	{"ember-modul", "Ember resolver modulu: app/initializers/x, app/config/environment", func(e *EPValue, _ *FileCtx) bool {
		return rxEmber.MatchString(e.Q) || rxEmberEnv.MatchString(e.Q)
	}},
	{"istemci-sablonu", "istemci sablonu: templates/Button.html, partials/x.html, x.hbs, x.mustache", func(e *EPValue, _ *FileCtx) bool {
		return rxTplDir.MatchString(e.Q) || rxTplExt.MatchString(e.Q)
	}},
	{"ikon-id", "Moodle pix / ikon idsi: i/loading_small, t/switch_plus (baska dosyada sadece i/ t/ e/ + snake_case)", func(e *EPValue, c *FileCtx) bool {
		return rxIcon.MatchString(e.Q) && (c.Moodle || rxIconStrict.MatchString(e.Q))
	}},
	{"kaynak-agaci", "sadece ./ ../ ile gelen kaynak agaci yolu: ./src/app/x, ../components/Footer", func(e *EPValue, _ *FileCtx) bool {
		return e.Dot && rxSrcTree.MatchString(e.Q)
	}},
}

var (
	rxReqPlugin  = rx(`^[A-Za-z][A-Za-z0-9_.-]*!`)
	rxAlias      = rx(`^[@~]/`)
	rxScoped     = rx(`^@[a-z0-9][a-z0-9._-]*/[A-Za-z0-9]`)
	rxVersioned  = rx(`^[A-Za-z0-9._-]+@[0-9]+\.[0-9]+[^/]*/`)
	rxMagento    = rx(`^[A-Z][A-Za-z0-9]*_[A-Z][A-Za-z0-9]*/(js|template|templates|web|view|css|images|fonts|i18n)(/|$)`)
	rxBuildDir   = rx(`(^|/)(node_modules|bower_components|jspm_packages|dist|esm|cjs|umd|fesm[0-9]*|bundles)(/|$)`)
	rxDrupalAjax = rx(`^[a-z0-9_]+/[a-z0-9_]+\.(ajax|drupal)$`)
	rxLocale     = rx(`(^|/)(locales?|nls|l10n|i18n)/[a-z][a-z]([-_][A-Za-z0-9][A-Za-z0-9]([A-Za-z0-9][A-Za-z0-9]?)?)?$`)
	rxEmber      = rx(`^[a-z0-9-]+/(initializers|instance-initializers|serializers|transforms)/`)
	rxEmberEnv   = rx(`^[a-z0-9-]+/config/environment$`)
	rxTplDir     = rx(`(^|/)(templates?|partials?)/[^/]+\.html?$`)
	rxTplExt     = rx(`\.(hbs|handlebars|mustache|ejs|pug|jade|njk|tmpl|jst|dust)$`)
	rxIcon       = rx(`^[a-z]/[A-Za-z][A-Za-z0-9_-]*$`)
	rxIconStrict = rx(`^[ite]/[a-z0-9]+_[a-z0-9_]+$`)
	rxSrcTree    = rx(`^(src|app|components?|containers|pages|views|layouts?|hooks|stores?|plugins|mixins|directives|composables|utils|helpers|shared|features|modules|assets|styles|theme|icons|locales?|i18n|environments?)/`)
)

// postDropRules: tum (korunmayan) degerlere.
var postDropRules = []DropRule{
	{"bundler-ici", "bundler / dev-server ici mutlak yol: /@vite/client, /__webpack_hmr (/@fs/ BILEREK yok)", func(e *EPValue, _ *FileCtx) bool { return rxBundler.MatchString(e.P) }},
	{"modul-semasi", "modul belirteci semasi (URL degil): virtual:x, node:fs, npm:pkg", func(e *EPValue, _ *FileCtx) bool { return rxModScheme.MatchString(e.P) }},
	{"sveltekit-takma-adi", "SvelteKit takma adlari: $app/navigation, $lib/x", func(e *EPValue, _ *FileCtx) bool { return rxSvelte.MatchString(e.P) }},
	{"modul-agaci", "ayni dosyada >= 3 farkli ./x/y require yolu: paketlenmis modul agaci (kucuk harfli)", func(e *EPValue, c *FileCtx) bool {
		return e.Dot && c.NReq >= 3 && reRequirePath.MatchString(e.V)
	}},
	{"tailwind", "Tailwind CSS sinifi (opaklik / kesir): bg-black/50, w-1/2", func(e *EPValue, _ *FileCtx) bool {
		return rxTailwind1.MatchString(e.P) || rxTailwind2.MatchString(e.P)
	}},
	{"saat-dilimi", "IANA saat dilimi: Europe/Istanbul, America/Argentina/Buenos_Aires", func(e *EPValue, _ *FileCtx) bool { return rxTZStrict.MatchString(e.P) }},
	{"svg-data", "SVG data: URI parcasi: /%3E%3C/svg%3E", func(e *EPValue, _ *FileCtx) bool {
		return rxPctTag.MatchString(e.P) && strings.Contains(model.LowerASCII(e.P), "svg")
	}},
	{"sinif-adi", "noktali sinif adi (slash yok): Ext.data.Store, sap.m.Button, Liferay.Util", dottedClass},
	{"statik-klasor", "statik / gorsel klasoru (uzantisiz): img/ css/ fonts/ ..; images/ icons/ sadece klasor gibiyse", staticDir},
	{"kisa-mutlak", "cok kisa tek parcali mutlak yol: /a/, /c/, /_s, /up", func(e *EPValue, _ *FileCtx) bool { return !e.Rel && rxShortAbs.MatchString(e.P) }},
	{"dojo-topic", "dojo pub/sub topicleri: /dojo/io/start, /dnd/drop", func(e *EPValue, _ *FileCtx) bool { return !e.Rel && rxDojoTopic.MatchString(e.P) }},
	{"mvc-parametre", "MVC/Zend parametre parcasi: /folderId/, /elementTypeId/1/id/, /isExternal/1", func(e *EPValue, _ *FileCtx) bool {
		return rxMVC1.MatchString(e.P) || rxMVC2.MatchString(e.P)
	}},
}

var (
	rxBundler   = rx(`^/(@vite/|@vite-plugin-|@react-refresh|@id/|__vite_ping|sockjs-node(/|$)|_next/webpack-hmr|__nextjs_|__nuxt_vite_node__|__parcel|__webpack_)`)
	rxModScheme = rx(`^(virtual|node|npm|jsr|bun|deno):`)
	rxSvelte    = rx(`^\$(app|lib|env|service-worker)(/|$)`)
	rxTailwind1 = rx(`^-?(tw-)?(bg|text|border|ring|shadow|from|via|to|fill|stroke|divide|outline|placeholder|decoration|accent|caret|ring-offset)-[a-z0-9-]+/[0-9]+$`)
	rxTailwind2 = rx(`^-?(tw-)?(w|h|basis|inset|inset-[xy]|top|left|right|bottom|translate-[xy]|m[trblxy]?|p[trblxy]?)-[0-9]+/[0-9]+$`)
	rxTZStrict  = rx(`^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)/[A-Z][A-Za-z0-9_+-]+(/[A-Z][A-Za-z_-]+)?$`)
	rxPctTag    = rx(`%3[CcEe]`)
	rxDotted    = rx(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$`)
	rxShortExt  = rx(`^[a-z0-9]{1,5}$`)
	rxHasExt    = rx(`\.[A-Za-z0-9]+$`)
	rxStaticDir = rx(`(^|/)(img|imgs|css|stylesheets|fonts|pix|cmaps|emoji|gfx)/`)
	rxMediaDir  = longest(`(^|/)(images?|icons?|font|styles?|sprites?|thumbs?|thumbnails?)/`)
	rxShortAbs  = rx(`^/[A-Za-z_][A-Za-z_]?/?$`)
	rxDojoTopic = rx(`^/(dojo|dnd)/`)
	rxMVC1      = rx(`^/?([A-Za-z]+/([0-9]+|true|false|[a-z]+)/)*([a-z]+[A-Z][A-Za-z]*|id)/$`)
	rxMVC2      = rx(`^/?(([a-z]+[A-Z][A-Za-z]*)/[0-9]+|[A-Za-z]+/(true|false))(/([a-z]+[A-Z][A-Za-z]*)/([0-9]+|true|false)?)*$`)
)

func longest(s string) *regexp.Regexp {
	r := regexp.MustCompile(s)
	r.Longest()
	return r
}

// dottedClass: ilk ya da son parca buyuk harfle baslar; son parca dosya uzantisi gibiyse
// (Rapor.pdf) kalir.
func dottedClass(e *EPValue, _ *FileCtx) bool {
	if strings.Contains(e.P, "/") || !rxDotted.MatchString(e.P) {
		return false
	}
	a := strings.Split(e.P, ".")
	first, last := a[0], a[len(a)-1]
	return (isUpperStart(first) || isUpperStart(last)) && !rxShortExt.MatchString(last)
}

func isUpperStart(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }

// staticDir: img/ css/ fonts/ pix/ .. her zaman; images/ icons/ font/ styles/ .. sadece klasor
// gibi kullanildiysa (/Content/images/a/b/, ./images/). image/delete, images/${id}, font/list KALIR.
func staticDir(e *EPValue, _ *FileCtx) bool {
	if rxHasExt.MatchString(e.P) {
		return false
	}
	lp := model.LowerASCII(e.P)
	if rxStaticDir.MatchString(lp) {
		return true
	}
	if strings.ContainsAny(e.P, "{:") {
		return false
	}
	loc := rxMediaDir.FindStringIndex(lp)
	if loc == nil {
		return false
	}
	r := e.P[loc[1]:]
	return strings.HasSuffix(e.P, "/") || strings.Contains(r, "/") || len(r) <= 2
}

// EndpointFilter tek bir JS dosyasinin endpoint degerlerine eleme kurallarini uygular.
type EndpointFilter struct {
	strict bool
	ns     *regexp.Regexp
}

// NewEndpointFilter moduleNS: MODULE_NS_RE ("" = ad alani kurali kapali).
func NewEndpointFilter(strict bool, moduleNS string) (*EndpointFilter, error) {
	f := &EndpointFilter{strict: strict}
	if moduleNS != "" {
		re, err := regexp.Compile("^(" + moduleNS + ")(/|$)")
		if err != nil {
			return nil, err
		}
		f.ns = re
	}
	return f, nil
}

// Context dosyanin tum degerlerinden baglami hesaplar (Moodle/Drupal mi, kac require yolu).
func (f *EndpointFilter) Context(values []string) *FileCtx {
	c := &FileCtx{ns: f.ns}
	seen := map[string]bool{}
	for _, v := range values {
		x := reLeadDots.ReplaceAllString(v, "")
		if !c.Moodle && (reMoodleFrank.MatchString(x) || reMoodleCore.MatchString(x) || reDrupal.MatchString(x)) {
			c.Moodle = true
		}
		if reRequirePath.MatchString(v) && !seen[x] {
			seen[x] = true
			c.NReq++
		}
	}
	return c
}

// NewEPValue degerin kurallarin kullandigi hallerini hesaplar.
func NewEPValue(v string) *EPValue {
	p := model.StripQuery(v)
	e := &EPValue{V: v, P: p, Q: p}
	e.Dot = strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../")
	e.Q = reLeadDots.ReplaceAllString(p, "")
	e.Rel = !reRelStart.MatchString(p)
	return e
}

// Protected: ?/&/= iceren, sunucu tarafi uzantili ya da sicak segmentli deger yapisal
// kurallarla ASLA atilmaz.
func Protected(e *EPValue) bool {
	return strings.ContainsAny(e.V, "?&=") || reProtectedExt.MatchString(e.P) || model.HotPath(e.P)
}

// DropReason degerin hangi eleme kuralina takildigini verir ("" = kalir).
func (f *EndpointFilter) DropReason(v string, c *FileCtx) string {
	if !f.strict {
		return ""
	}
	e := NewEPValue(v)
	for _, r := range preDropRules {
		if r.Match(e, c) {
			return r.Name
		}
	}
	if model.IsAbsURL(v) || Protected(e) {
		return "" // mutlak URL: scope / bulut mantigi karar verir
	}
	if e.Rel || e.Dot {
		for _, r := range relDropRules {
			if r.Match(e, c) {
				return r.Name
			}
		}
	}
	for _, r := range postDropRules {
		if r.Match(e, c) {
			return r.Name
		}
	}
	return ""
}

// Filter bir dosyanin degerlerinden elenmeyenleri (sira korunarak) dondurur.
func (f *EndpointFilter) Filter(values []string) []string {
	if !f.strict {
		return values
	}
	c := f.Context(values)
	out := values[:0:0]
	for _, v := range values {
		if f.DropReason(v, c) == "" {
			out = append(out, v)
		}
	}
	return out
}

// DropRuleNames belgeleme / test icin tum eleme kurali adlari.
func DropRuleNames() []string {
	var out []string
	for _, t := range [][]DropRule{preDropRules, relDropRules, postDropRules} {
		for _, r := range t {
			out = append(out, r.Name)
		}
	}
	return out
}
