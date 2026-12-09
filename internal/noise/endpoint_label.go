package noise

import (
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// Label bir endpoint degerinin etiketleme sonucu.
type Label struct {
	Noise string // "" = gercek; aksi halde kural adi
	Weak  bool   // [zayif]: "Pasif/Aktif" gibi kelime ciftleri (raporda kalir)
}

// LabelCtx bir dosyadaki baglam bilgisi: import/require/define argumanlari ve olay adlari.
type LabelCtx struct {
	Import map[string]bool
	Event  map[string]bool
}

// LabelRule bir etiket kurali. Kurallar SIRAYLA denenir, ilk uyan kazanir.
type LabelRule struct {
	Name  string // JSON'daki "noise" degeri
	Doc   string
	Match func(e *labelValue) bool
}

type labelValue struct {
	V, P  string
	Hot   bool // sicak segment
	Slash bool // P "/" ile basliyor
	ctx   *LabelCtx
}

var (
	rxQueryish   = rx(`=[^=]`)
	rxMDN        = rx(`^/API/[A-Z][A-Za-z]+/[a-z][A-Za-z]+$`)
	rxOOXML1     = rx(`^/?(xl|_rels|docProps|customXml)/`)
	rxOOXML2     = rx(`^/?word/(document|styles|settings|fontTable|webSettings|numbering|footnotes|endnotes|comments|header[0-9]*|footer[0-9]*|theme|media|_rels)`)
	rxOOXML3     = rx(`^/?ppt/(slides|slideLayouts|slideMasters|presentation|theme|media|_rels|notesSlides)`)
	rxServerExt  = rx(`\.(php[0-9]?|aspx?|ashx|asmx|axd|svc|jsp|jspx|do|action|cgi|pl|py|rb|cfm|json|xml)$`)
	rxEventShape = rx(`[A-Za-z0-9]:[A-Za-z]`)
	// TZ saat dilimi (etiket icin genis: US/Samoa, Canada/Atlantic dahil). Secret kurallari da kullanir.
	TZ           = rx(`^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc|US|Canada|Mexico|Brazil|Chile)/[A-Z][A-Za-z0-9_+-]*(/[A-Z][A-Za-z_-]*)?$`)
	rxMimeShape  = rx(`^[a-z][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)
	rxMimeTop    = rx(`^(application|audio|video|image|text|font|model|multipart|message|chemical|httpd|x-office|x-[a-z]+)/`)
	rxMimeSubX   = rx(`^(x-|vnd\.|prs\.|ms-)`)
	rxMimeList   = rx(`^(java|onenote|msonenote|wordperfect|oxps|divx|apng|tga|ogg|flac|aac|mpeg|mp4|mp3|wav|webm|quicktime|avi|wmv|flv|mkv|heic|heif|jxl|jp2|tiff|bmp|ico|icon|svg|pdf|zip|rtf|postscript|msword|epub|gzip|tar|rar|wasm|json|xml|csv|calendar|vcard|partytown|plain|html|css|javascript|ecmascript|typescript|markdown|directory|octet-stream|pkcs7-mime|pkcs7-signature)$`)
	rxMimeOddTop = rx(`^(httpd|x-office|chemical|x-[a-z]+)$`)
	rxMimeCodec  = rx(`^[a-z0-9]+-[0-9]+$`)
	rxMDN2       = rx(`^/?[a-z][a-z]-[A-Z][A-Z]/docs/`)
	rxPDFName    = rx(`^/((ASCII85|ASCIIHex|Flate|LZW|RunLength|CCITTFax|DCT|JBIG2|JPX|Crypt)(Decode|Encode)|XObject|EncryptionInfo|FontDescriptor|FontFile[23]?|ProcSet|MediaBox|CropBox|Annots|AcroForm|Catalog|Subtype)$`)
	rxCSS1       = rx(`^[0-9.]+(px|em|rem|%|vh|vw|fr)/`)
	rxCSS2       = rx(`^aspect-[0-9]+/[0-9]+$`)
	rxUA         = rx(`^(mozilla|chrome|safari|firefox|version|applewebkit|gecko|trident|edge|edg|opr|opera|msie|rv|mobile|crios|fxios|samsungbrowser)/[0-9.]*$`)
	rxDateWords  = rx(`^[A-Za-z]+([/.: -][A-Za-z]+)+$`)
	rxDateSplit  = rx(`[/.: -]`)
	rxWeakShape  = rx(`^[A-Z][A-Za-z]*(/[A-Za-z]+)(/[A-Za-z]+)?$`)
	rxWeakKW     = rx(`^(api|rest|rpc|graphql|admin|auth|login|logout|user|users|account|upload|download|file|files|report|reports|rapor|export|import|search|query|get|set|list|add|delete|update|create|edit|save|service|services|handler|controller|ajax|internal|debug|v[0-9]+)$`)
	rxCamelJoin  = rx(`[a-z][A-Z]`)
	rxB64Shape   = rx(`^/?[A-Za-z0-9+/]+=?=?$`)
)

// labelRulesCtx: sicak olsa da uygulanir (bash ile ayni sira).
var labelRulesCtx = []LabelRule{
	{"import", "import / require / define argumani (goreli modul yolu)", func(e *labelValue) bool {
		return !e.Slash && e.ctx != nil && e.ctx.Import[e.V]
	}},
	{"olay", "olay / hook adi (.on / addEventListener / addAction ... argumani)", func(e *labelValue) bool {
		return !e.Slash && e.ctx != nil && e.ctx.Event[e.V]
	}},
	{"olay", "olay adi sekli: \"calendar/crud:initModal\" (harf:harf; /:id rota parametresi DEGIL)", func(e *labelValue) bool {
		return !e.Slash && !e.Hot && !strings.Contains(e.V, "${") && rxEventShape.MatchString(e.P)
	}},
	{"saat-dilimi", "IANA saat dilimi: US/Samoa, America/Argentina/Buenos_Aires", func(e *labelValue) bool { return TZ.MatchString(e.P) }},
	{"mime", "MIME tipi (dar kural: image/delete, message/send-sms rota olarak kalir)", isMime},
}

// labelRulesCold: sadece sicak segment tasimayan degerlere.
var labelRulesCold = []LabelRule{
	{"base64", "base64 parcasi: hicbir parca kelime degil + (== dolgusu ya da >= 8 karakter karisik harf)", func(e *labelValue) bool { return isBase64Path(e.P) }},
	{"mdn", "MDN dokuman yolu: /tr-TR/docs/..", func(e *labelValue) bool { return rxMDN2.MatchString(e.P) }},
	{"pdf-ad", "PDF ic adi: /FlateDecode, /XObject", func(e *labelValue) bool { return rxPDFName.MatchString(e.P) }},
	{"css", "CSS degeri: 3.6px/2px, aspect-4/3", func(e *labelValue) bool { return rxCSS1.MatchString(e.P) || rxCSS2.MatchString(e.P) }},
	{"tarayici", "tarayici belirteci: firefox/3.5, Trident/7.0", func(e *labelValue) bool { return rxUA.MatchString(model.LowerASCII(e.P)) }},
	{"tarih", "tarih formati: dd/MM/yyyy, QQQ/yyyy", isDateFormat},
}

// isMime: MIME sekli + standart alt tip (x-, vnd., +, bilinen liste, codec).
func isMime(e *labelValue) bool {
	p := e.P
	if e.Slash || !rxMimeShape.MatchString(p) || !rxMimeTop.MatchString(p) {
		return false
	}
	tp, st, _ := strings.Cut(p, "/")
	return rxMimeSubX.MatchString(st) || strings.ContainsAny(st, ".+") || rxMimeList.MatchString(st) ||
		(strings.ContainsAny(st, "-0123456789") && rxMimeOddTop.MatchString(tp)) ||
		(rxMimeCodec.MatchString(st) && len(st) <= 6)
}

// wordRE: "kelime" segmenti (base64 / rastgele parca testi icin).
var wordRE = []*regexp.Regexp{
	rx(`^[a-z]+[0-9]*$`), rx(`^[A-Z]?[a-z]+([A-Z][a-z]+)*[0-9]*$`), rx(`^[A-Z][A-Z]+([A-Z][a-z]+)*$`),
	rx(`^[A-Z]+[a-z][a-z][a-z]+([A-Z][a-z]+)*[0-9]*$`), rx(`^[0-9]+$`), rx(`^v[0-9]+$`),
}

func isWord(s string) bool {
	for _, r := range wordRE {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

func isBase64Path(v string) bool {
	if !rxB64Shape.MatchString(v) {
		return false
	}
	if strings.Contains(v, "+") || strings.Contains(v, "//") {
		return true
	}
	words, total, mixed := 0, 0, false
	for _, part := range strings.Split(v, "/") {
		if part == "" {
			continue
		}
		x := strings.TrimRight(part, "=")
		if isWord(x) {
			words++
		}
		total += len(x)
		if strings.ContainsAny(x, upperChars) && strings.ContainsAny(x, lowerChars) {
			mixed = true
		}
	}
	return words == 0 && (strings.HasSuffix(v, "=") || (total >= 8 && mixed))
}

const (
	upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars = "abcdefghijklmnopqrstuvwxyz"
)

// isDateFormat: her parca ayni tarih harfinin tekrari (yyyy, MM, dd, HH, QQQ ..).
func isDateFormat(e *labelValue) bool {
	if e.Slash || !strings.Contains(e.P, "/") || !rxDateWords.MatchString(e.P) {
		return false
	}
	for _, part := range rxDateSplit.Split(e.P, -1) {
		if !dateToken(part) {
			return false
		}
	}
	return true
}

func dateToken(s string) bool {
	if s == "" || !strings.ContainsRune("yMdHhmsSQEaZXwDGkKuW", rune(s[0])) {
		return false
	}
	return strings.Trim(s, s[:1]) == ""
}

// EndpointLabeler ep_noise karsiligi.
type EndpointLabeler struct{ strict bool }

// NewEndpointLabeler strict=false: hicbir etiket uygulanmaz.
func NewEndpointLabeler(strict bool) *EndpointLabeler { return &EndpointLabeler{strict: strict} }

// Label tek degeri etiketler.
func (l *EndpointLabeler) Label(v string, ctx *LabelCtx) Label {
	if !l.strict {
		return Label{}
	}
	p := model.StripQuery(v)
	// asla etiketlenmez: mutlak URL, query/parametre (sondaki = / == base64 dolgusu parametre sayilmaz)
	if model.IsAbsURL(v) || strings.ContainsAny(v, "?&") || rxQueryish.MatchString(v) {
		return Label{}
	}
	if rxMDN.MatchString(v) {
		return Label{Noise: "mdn"}
	}
	if rxOOXML1.MatchString(p) || strings.HasSuffix(p, ".rels") || strings.Contains(p, "[Content_Types]") ||
		rxOOXML2.MatchString(p) || rxOOXML3.MatchString(p) {
		return Label{Noise: "ooxml"}
	}
	if rxServerExt.MatchString(p) {
		return Label{}
	}
	e := &labelValue{V: v, P: p, Hot: model.HotPath(p), Slash: strings.HasPrefix(p, "/"), ctx: ctx}
	for _, r := range labelRulesCtx {
		if r.Match(e) {
			return Label{Noise: r.Name}
		}
	}
	if !e.Hot {
		for _, r := range labelRulesCold {
			if r.Match(e) {
				return Label{Noise: r.Name}
			}
		}
	}
	// zayif: "Pasif/Aktif", "True/False" (bas harf buyuk kelime ciftleri / ucluleri)
	if !e.Slash && !e.Hot && rxWeakShape.MatchString(p) {
		for _, part := range strings.Split(p, "/") {
			if rxWeakKW.MatchString(model.LowerASCII(part)) || rxCamelJoin.MatchString(part) {
				return Label{}
			}
		}
		return Label{Weak: true}
	}
	return Label{}
}

// LabelRuleNames tum etiket adlari (belgeleme / test).
func LabelRuleNames() []string {
	out := []string{"mdn", "ooxml"}
	for _, t := range [][]LabelRule{labelRulesCtx, labelRulesCold} {
		for _, r := range t {
			out = append(out, r.Name)
		}
	}
	return out
}
