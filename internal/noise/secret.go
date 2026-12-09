package noise

import (
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// ---------------------------------------------------------------------------------------
// Secret sert reddi (STRICT=1): deger hicbir kosulda secret olamaz -> hic gosterilmez.
// ---------------------------------------------------------------------------------------

// HardRule bir secret sert ret kurali.
type HardRule struct {
	Name  string
	Doc   string
	Match func(w, l string) bool // w: deger, l: kucuk harfli deger
}

var (
	rxHardURL        = rx(`^(https?:|/|\.\.?/|#|\.[A-Za-z])`)
	rxHardScheme     = rx(`^(mailto|tel|sms|data|javascript|blob|file|about|wss?|ftp):`)
	rxHardTemplate   = rx(`\$\{|\{\{|\}\}|^%.*%$|^<.*>$|^\[.*\]$|^__.*__$`)
	rxHardPlaceExact = rx(`^(x+|\*+|\.+|-+|_+|#+|0+|1+|1234567?8?9?0?|test(ing)?|demo|sample|example|dummy|placeholder|null|undefined|none|true|false|string|changeme|redacted|hidden|required|optional|default)$`)
	rxHardPlace      = rx(`xxxx|\*\*\*\*|\.\.\.\.|^(your|my)[_-]|(^|[_-])(insert|replace|change|put|enter)[_-]?(me|your|here)|(^|[_-])here$|^(example|sample|dummy|fake|placeholder|test)[_-]|[_-](example|sample|dummy|placeholder)$`)
	rxHardYour       = rx(`^(your|Your|my|My)[A-Z]`)
	rxHardCode       = rx(`[(){};|,<>]`)
	rxHardWordsOnly  = rx(`^[A-Za-z_$./:@-]+$`)
	rxNonAlpha       = rx(`[^A-Za-z]+`)
	rxHardNumbered   = rx(`^[A-Za-z0-9]+([._:/-]+[A-Za-z0-9]+)+$`)
	rxNumSep         = rx(`[._:/-]+`)
	rxDigits         = rx(`^[0-9]+$`)
	rxLowerDigits    = rx(`^[a-z]+[0-9]+$`)
	rxLetters        = rx(`^[A-Za-z]+$`)
	rxCSSModule      = rx(`^[A-Za-z][A-Za-z0-9-]*_[A-Za-z][A-Za-z0-9-]*__[A-Za-z0-9_-]+$`)
	rxConstName      = rx(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$`)
	rxLowerPath      = rx(`^[!*]?\.?[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
	rxFileName       = rx(`\.(m?js|jsx|tsx?|css|s[ac]ss|less|json|html?|xml|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|map|vue|md|txt)$`)
	rxAlphabet       = rx(`abcdefghijklmnop|qwertyuiop|^0123456789abcdef$|0123456789abcdefabcdef`)
)

var hardRules = []HardRule{
	{"kisa", "6 karakterden kisa", func(w, _ string) bool { return len(w) < 6 }},
	{"non-ascii", "non-ASCII: i18n metni (Sifre)", func(w, _ string) bool { return model.HasNonASCII(w) }},
	{"url-yol", "url / yol / css secici", func(w, _ string) bool { return rxHardURL.MatchString(w) || strings.Contains(w, "://") }},
	{"sema", "semali URL (mailto:, data: ..)", func(_, l string) bool { return rxHardScheme.MatchString(l) }},
	{"sablon", "sablon: ${x}, {{x}}, %x%, <x>, [x], __x__", func(w, _ string) bool { return rxHardTemplate.MatchString(w) }},
	{"yer-tutucu", "degerin KENDISI yer tutucu (\"...EXAMPLEKEY9\" gibi icinde gecmesi yetmez)", func(w, l string) bool {
		return rxHardPlaceExact.MatchString(l) || rxHardPlace.MatchString(l) || rxHardYour.MatchString(w)
	}},
	{"harfsiz", "harfsiz: tarih, surum, sayi", func(w, _ string) bool { return !strings.ContainsAny(w, upperChars+lowerChars) }},
	{"kod-parcasi", "kod parcasi / liste: \"+this.x+\", \"a,b\", \"x|y\", \"[CDATA[\", \":x\"", func(w, _ string) bool {
		return rxHardCode.MatchString(w) || strings.ContainsAny(w, "[]") ||
			(strings.HasPrefix(w, "+") && strings.HasSuffix(w, "+")) || strings.HasPrefix(w, ":") || strings.HasSuffix(w, ":")
	}},
	{"kelime-dizisi", "rakamsiz kelime dizisi: ArrowDown, btn-primary-large, application/json", wordSequence},
	{"numarali-tanimlayici", "kelime + sayi parcalari ayracla: item-12, row_3, col-md-6", numberedIdent},
	{"css-modul", "CSS Modules sinifi: Header_wrapper__3xYz9", func(w, _ string) bool { return rxCSSModule.MatchString(w) }},
	{"sabit-adi", "SABIT_ADI: MAX_3D_TEXTURE_SIZE", func(w, _ string) bool { return rxConstName.MatchString(w) }},
	{"nesne-yolu", "kucuk harf nesne yolu / i18n anahtari / host", func(w, l string) bool { return l == w && rxLowerPath.MatchString(w) }},
	{"dosya-adi", "dosya adi / yolu", func(_, l string) bool { return rxFileName.MatchString(l) }},
	{"alfabe", "alfabe sabiti (base64 / base36 / hex tablosu)", func(_, l string) bool { return rxAlphabet.MatchString(l) }},
}

func wordSequence(w, _ string) bool {
	if strings.ContainsAny(w, "0123456789") || !rxHardWordsOnly.MatchString(w) {
		return false
	}
	for _, part := range rxNonAlpha.Split(w, -1) {
		if part != "" && !Wordish(part) {
			return false
		}
	}
	return true
}

func numberedIdent(w, _ string) bool {
	if !rxHardNumbered.MatchString(w) {
		return false
	}
	for _, a := range rxNumSep.Split(w, -1) {
		if !(rxDigits.MatchString(a) || rxLowerDigits.MatchString(a) || (rxLetters.MatchString(a) && Wordish(a))) {
			return false
		}
	}
	return true
}

// HardReject degerin hangi sert ret kuralina takildigi ("" = gecer).
func HardReject(w string) string {
	l := model.LowerASCII(w)
	for _, r := range hardRules {
		if r.Match(w, l) {
			return r.Name
		}
	}
	return ""
}

// ---------------------------------------------------------------------------------------
// Kelime / tanimlayici yardimcilari (seviye ve etiket kurallari kullanir).
// ---------------------------------------------------------------------------------------

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// humps camelCase "kambur" sayisi: ilk karakter + kucuk harfe komsu her buyuk harf.
func humps(s string) int {
	h := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 || (isUpper(c) && ((i > 0 && isLower(s[i-1])) || (i+1 < len(s) && isLower(s[i+1])))) {
			h++
		}
	}
	return h
}

// Wordish kelime gibi harf parcasi: tek harf tipi, buyuk harf orani <= 1/3 ya da kambur
// ortalamasi >= 2.4 (toJSON, XMLHttpRequest evet; QwErTyUiOp gibi rastgele karisik hayir).
func Wordish(s string) bool {
	if !strings.ContainsAny(s, upperChars) || !strings.ContainsAny(s, lowerChars) {
		return true
	}
	n, u := len(s), 0
	for i := 0; i < n; i++ {
		if isUpper(s[i]) {
			u++
		}
	}
	if u*3 <= n {
		return true
	}
	return float64(n) >= 2.4*float64(humps(s))
}

var rxCamelID = rx(`^[A-Za-z][A-Za-z0-9]*$`)

// CamelID az rakamli camelCase tanimlayici: Uint8ClampedArray, uniformMatrix4x3fv, Context2D
// (<= 2 rakam, >= 2 kambur, rakamsiz hali kambur ort. >= 3.5). Deneme54 (tek kambur) haric.
func CamelID(w string) bool {
	if !rxCamelID.MatchString(w) || !strings.ContainsAny(w, upperChars) || !strings.ContainsAny(w, lowerChars) {
		return false
	}
	u := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, w)
	if len(w)-len(u) > 2 {
		return false
	}
	h := humps(u)
	return h >= 2 && float64(len(u)) >= 3.5*float64(h)
}

var rxIdent = rx(`^[A-Za-z][A-Za-z0-9]*([._-][A-Za-z0-9]+)*$`)

// Ident kod tanimlayicisi: parcalarinin cogu sesli harfli kelime (getBase64FromUrl,
// TextureManager.readUint8TextureAsFloat). Rastgele anahtar kelime parcasi uretmez -> 0.
// Donus: kelime parcasi sayisi (0 = tanimlayici degil).
func Ident(w string) int {
	if !rxIdent.MatchString(w) {
		return 0
	}
	nw, ns := 0, 0
	x := w
	for x != "" {
		c := x[0]
		if c == '.' || c == '_' || c == '-' {
			x = x[1:]
			continue
		}
		var L int
		switch {
		case isLower(c) || (isUpper(c) && len(x) > 1 && isLower(x[1])):
			L = 1
			for L < len(x) && isLower(x[L]) {
				L++
			}
		case isUpper(c):
			L = 1
			for L < len(x) && isUpper(x[L]) {
				L++
			}
			if L > 1 && L < len(x) && isLower(x[L]) {
				L--
			}
		case isDigit(c):
			L = 1
			for L < len(x) && isDigit(x[L]) {
				L++
			}
			x = x[L:]
			if L > 4 {
				ns++
			}
			continue
		default:
			return 0
		}
		part := x[:L]
		x = x[L:]
		if L >= 3 && strings.ContainsAny(part, "aeiouyAEIOUY") {
			nw++
		} else {
			ns++
		}
	}
	if nw >= 2 && ns*2 <= nw {
		return nw
	}
	return 0
}

// randomName isim rastgele mi (obfuscator string tablosu: Kq7X, IReQm): hicbir parca kelime
// degil ve en uzun parca >= 4.
func randomName(s string) bool {
	words, longest := 0, 0
	for _, a := range rxNonAlnum.Split(s, -1) {
		if a == "" {
			continue
		}
		if len(a) > longest {
			longest = len(a)
		}
		if isNameWord(a) {
			words++
		}
	}
	return words == 0 && longest >= 4
}

var (
	rxNonAlnum = rx(`[^A-Za-z0-9]+`)
	nameWordRE = []*regexp.Regexp{
		rx(`^[a-z]+[0-9]*$`), rx(`^[A-Z]?[a-z]+([A-Z][a-z]+)*[0-9]*$`), rx(`^[A-Z][A-Z]+([A-Z][a-z]+)*[0-9]*$`),
		rx(`^[A-Z]+[a-z][a-z][a-z]+([A-Z][a-z]+)*[0-9]*$`), rx(`^[0-9]+$`),
	}
)

func isNameWord(s string) bool {
	for _, r := range nameWordRE {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

var rxEmoji = rx(`^[0-9A-F]+(-[0-9A-F]+)*$`)

// isEmoji emoji / Unicode kod noktasi dizisi: 1F468-200D-1F37C (her parca 4-6 BUYUK hex).
func isEmoji(w string) bool {
	if !rxEmoji.MatchString(w) {
		return false
	}
	for _, a := range strings.Split(w, "-") {
		if len(a) < 4 || len(a) > 6 {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------------------
// Secret gurultu ETIKETLERI (silmez; metinde gizli, JSON'da "noise"). Bilinen formatlar
// ([yuksek]) bu kurallara HIC girmez (ilke 3).
// ---------------------------------------------------------------------------------------

// SecretCand etiket kurallarinin gordugu atama adayi.
type SecretCand struct {
	Name   string // isim (bos olabilir)
	Base   string // ismin son noktadan sonraki kismi
	LBase  string // Base kucuk harf
	Value  string // deger (Bearer oneki atilmis)
	Root   bool   // isim secret koku tasiyor
	Strong bool   // deger guclu
}

// SecretLabelRule bir secret etiket kurali.
type SecretLabelRule struct {
	Name  string
	Doc   string
	Match func(c *SecretCand) bool
}

var (
	rxChunkName  = rx(`node_modules|_dist_|_esm_|_m?js$|-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$`)
	rxHexLower   = rx(`^[0-9a-f]+$`)
	rxSecMime    = rx(`^(application|audio|video|image|text|font|model|multipart|message)/[A-Za-z0-9][A-Za-z0-9.+-]*$`)
	rxSemver     = rx(`^v?[0-9]+\.[0-9]+(\.[0-9]+)?([-+][0-9A-Za-z.-]+)?$`)
	rxSRI        = rx(`^sha(256|384|512)-`)
	rxPubKey     = rx(`^MII[BC]IjANBgkqhkiG9w0BAQEFAAOC`)
	rxASN1       = rx(`^30[0-9a-f][0-9a-f]30[0-9a-f][0-9a-f]06`)
	rxSVGB64     = rx(`^(PHN2Zy|PD94bWwg|PCFET0NUWVBF)`)
	rxFileQuery  = rx(`^[A-Za-z0-9_.~/-]*[A-Za-z0-9_-]\.[A-Za-z][A-Za-z0-9]{0,5}\?[A-Za-z0-9_.~%&=+-]*$`)
	rxExprEq     = rx(`==[^=]`)
	rxCSSSel     = rx(`^[a-z][a-z0-9]*#[A-Za-z_-][A-Za-z0-9_-]*$`)
	rxHTMLAttr   = rx(`^(class|classname|style|id|name|type|role|for|htmlfor|placeholder|title|alt|tabindex)$`)
	rxHTMLPrefix = rx(`^(ng|v|x|data|aria)-`)
	rxSecretWord = rx(`secret|pass|pwd|token|auth|cred|private`)
	rxLowerAlnum = rx(`^[0-9a-z]+$`)
	rxJSIdent    = rx(`^[_$A-Za-z][_$A-Za-z0-9]*$`)
	rxCamelBump  = rx(`[a-z][A-Z0-9]|[0-9][A-Z]`)
	rxShortName  = rx(`^(ak|sk|pk|pw|ck|cs|ks|tk|at|rt)$`)
)

var secretLabelRules = []SecretLabelRule{
	{"chunk-hash", "webpack chunk hash'i: {\"node_modules_x_dist_..._mjs\":\"3f7a91c2e5b8d40a6c1f\"}", func(c *SecretCand) bool {
		return rxChunkName.MatchString(c.Name) && rxHexLower.MatchString(c.Value) && (len(c.Value) == 8 || len(c.Value) == 20)
	}},
	{"emoji", "emoji / Unicode kod noktasi dizisi: 1F469-1F3FF-200D", func(c *SecretCand) bool { return isEmoji(c.Value) }},
	{"mime", "MIME tipi", func(c *SecretCand) bool { return rxSecMime.MatchString(c.Value) }},
	{"saat-dilimi", "IANA saat dilimi", func(c *SecretCand) bool { return TZ.MatchString(c.Value) }},
	{"surum", "surum: 1.2.3, v2.0.0-beta", func(c *SecretCand) bool { return rxSemver.MatchString(c.Value) }},
	{"sri", "Subresource Integrity: sha384-...", func(c *SecretCand) bool { return rxSRI.MatchString(c.Value) }},
	{"public-key", "PUBLIC key govdesi (MIIBIjANBgkqh...)", func(c *SecretCand) bool { return rxPubKey.MatchString(c.Value) }},
	{"asn1", "ASN.1 / DER hex (hash algoritma OID oneki)", func(c *SecretCand) bool { return rxASN1.MatchString(c.Value) }},
	{"svg-base64", "base64 SVG / XML / HTML", func(c *SecretCand) bool { return rxSVGB64.MatchString(c.Value) }},
	// Sorgulu dosya yolu bir endpoint'tir, secret degil (bolum 2'de zaten var). Silinmez, etiketlenir:
	// query'de gercek bir token olabilir (cb.php?token=..). Isim secret kokuyse uygulanmaz.
	{"dosya-yolu", "sorgulu dosya yolu (kok isim degilken): get_data.php?id=1, rapor.aspx?tip=2", func(c *SecretCand) bool {
		return !c.Root && rxFileQuery.MatchString(c.Value)
	}},
	{"ifade", "kod ifadesi (kok isim degilken): a==b, x!=y, a&&b, !x (sondaki == base64 dolgusu sayilmaz)", func(c *SecretCand) bool {
		w := c.Value
		return !c.Root && (rxExprEq.MatchString(w) || strings.Contains(w, "!=") || strings.Contains(w, "&&") || strings.HasPrefix(w, "!"))
	}},
	{"css-secici", "CSS secici (kok isim degilken): div#main", func(c *SecretCand) bool { return !c.Root && rxCSSSel.MatchString(c.Value) }},
	{"html-attr", "HTML attribute adi (kok isim degilken): class, ng-if, data-x, :prop, @click", func(c *SecretCand) bool {
		return !c.Root && (rxHTMLAttr.MatchString(c.LBase) || rxHTMLPrefix.MatchString(c.Base) ||
			strings.HasPrefix(c.Base, ":") || strings.HasPrefix(c.Base, "@"))
	}},
	{"kod-anahtari", "isim tam \"key\": React key, metot adi, zayif camelCase (deger secret kelimesi icermiyorsa)", func(c *SecretCand) bool {
		w := c.Value
		if c.LBase != "key" || rxSecretWord.MatchString(model.LowerASCII(w)) {
			return false
		}
		return (!c.Strong && rxLowerAlnum.MatchString(w) && strings.ContainsAny(w, "0123456789") && strings.ContainsAny(w, lowerChars) && len(w) <= 8) ||
			Ident(w) >= 3 ||
			(!c.Strong && rxJSIdent.MatchString(w) && rxCamelBump.MatchString(w) && strings.ContainsAny(w, upperChars))
	}},
	{"tanimlayici", "kod tanimlayicisi (kok isim degilken): getBase64FromUrl", func(c *SecretCand) bool { return !c.Root && Ident(c.Value) > 0 }},
	{"minify-ad", "1-2 harfli minify adi (ak sk pk pw ck cs ks tk at rt haric)", func(c *SecretCand) bool {
		return !c.Root && c.Name != "" && len(c.Base) <= 2 && !rxShortName.MatchString(c.LBase)
	}},
	{"obfuscator", "obfuscator string tablosu adi: Kq7X, IReQm", func(c *SecretCand) bool { return !c.Root && c.Name != "" && randomName(c.Name) }},
}

// SecretLabel atama adayinin gurultu etiketi ("" = gercek).
func SecretLabel(c *SecretCand) string {
	c.Base = c.Name
	if i := strings.LastIndex(c.Name, "."); i >= 0 {
		c.Base = c.Name[i+1:]
	}
	c.LBase = model.LowerASCII(c.Base)
	for _, r := range secretLabelRules {
		if r.Match(c) {
			return r.Name
		}
	}
	return ""
}

// SecretLabelNames tum secret etiket adlari (+ "pem-baslik").
func SecretLabelNames() []string {
	out := []string{"pem-baslik"}
	for _, r := range secretLabelRules {
		out = append(out, r.Name)
	}
	return out
}

// HardRuleNames tum sert ret kural adlari.
func HardRuleNames() []string {
	var out []string
	for _, r := range hardRules {
		out = append(out, r.Name)
	}
	return out
}
