package secret

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/umutguvenxyz/gong/internal/model"
)

// Kodlanmis secret'lar:
//
//	Authorization: "Basic dXNlcjpwYXNz"   -> [yuksek][basic-auth] (user:pass cozulur)
//	atob("QUtJQS4uLg==")                   -> cozulen metin TAM taranir (bilinen + atama)
//	"QUtJQUlPU0ZPRE5ON0VYQU1QTEU="          -> cozulen metinde SADECE bilinen formatlar
//
// Cozulen metin yazdirilabilir degilse (ikili veri, resim) atilir: rastgele base64
// bloklarindan yanlis pozitif cikmaz. Kategoriye "(base64)" eklenir.
//
// Hiz: dev bundle'larda tum dosyayi regex'le taramak pahali. Cagri ve Basic kaliplari once
// sabit anahtar kelimeyle (bytes.Index) bulunur, regex sadece o pencerede calisir; base64
// literal'leri elle taranir.
var (
	decodeCallRe = regexp.MustCompile("^\\(\\s*[\"'`]([A-Za-z0-9+/_-]{8,}={0,2})[\"'`]")
	basicRe      = regexp.MustCompile(`^[ \t]+([A-Za-z0-9+/]{8,512}={0,2})`)
	basicCredRe  = regexp.MustCompile(`^[^:[:space:]]{1,128}:[^[:space:]]{1,256}$`)
	decodeFuncs  = [][]byte{[]byte("atob"), []byte("Buffer.from"), []byte("Base64.decode"), []byte("base64.decode"), []byte("decodeBase64"),
		[]byte("base64Decode"), []byte("b64decode")}
)

// window kelimeden sonraki en fazla n bayt.
func window(raw []byte, i, n int) []byte {
	if i+n > len(raw) {
		return raw[i:]
	}
	return raw[i : i+n]
}

func isIdent(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// eachWord kelimenin her gecisinde (oncesi tanimlayici karakteri degilse) fn(kelime sonu).
func eachWord(raw, w []byte, fn func(end int)) {
	for off := 0; ; {
		i := bytes.Index(raw[off:], w)
		if i < 0 {
			return
		}
		i += off
		off = i + len(w)
		if i > 0 && isIdent(raw[i-1]) && w[0] != '.' && isIdent(w[0]) {
			continue
		}
		fn(off)
	}
}

// b64Literals tirnak icindeki >= 20 karakterlik base64 dizgileri (elle tarama; regex'ten
// ~20 kat hizli): "QUtJQ..." , 'QUtJQ...=' , `QUtJQ...==`
func b64Literals(raw []byte, fn func(lit []byte)) {
	isQ := func(c byte) bool { return c == '"' || c == '\'' || c == '`' }
	isB := func(c byte) bool {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
	}
	for i := 0; i < len(raw); {
		if !isQ(raw[i]) {
			i++
			continue
		}
		j := i + 1
		for j < len(raw) && isB(raw[j]) {
			j++
		}
		k := j
		for k < len(raw) && k-j < 2 && raw[k] == '=' {
			k++
		}
		if k < len(raw) && isQ(raw[k]) && j-i-1 >= 20 {
			fn(raw[i+1 : k])
			i = k + 1
			continue
		}
		if j > i+1 {
			i = j
		} else {
			i++
		}
	}
}

// maxB64Len bundan uzun base64 cozulmez (gomulu resim / font).
const maxB64Len = 8192

// maxB64Lits dosya basina cozulen base64 literal ust siniri (dev bundle'larda zaman korumasi).
const maxB64Lits = 20000

const b64Suffix = "(base64)"

func (c *Checker) decoded(raw []byte, K map[string]bool) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	// Basic auth
	eachWord(raw, []byte("Basic"), func(end int) {
		m := basicRe.FindSubmatch(window(raw, end, 600))
		if m == nil {
			return
		}
		b := string(m[1])
		if seen["basic "+b] {
			return
		}
		seen["basic "+b] = true
		d, ok := decodeB64(b)
		if !ok || !basicCredRe.Match(d) {
			return
		}
		K[b] = true // ayni deger atama olarak tekrar raporlanmasin
		out = append(out, model.Finding{Kind: model.KindSecret, Category: "basic-auth", Level: model.LevelHigh,
			Value: "Basic " + b + " (" + string(d) + ")"})
	})

	// atob(...) / Buffer.from(...): cozulen metin tam taranir (ic ice cozme yok)
	for _, fn := range decodeFuncs {
		eachWord(raw, fn, func(end int) {
			m := decodeCallRe.FindSubmatch(window(raw, end, maxB64Len+64))
			if m == nil {
				return
			}
			b := string(m[1])
			if len(b) > maxB64Len || seen["call "+b] {
				return
			}
			seen["call "+b] = true
			d, ok := decodeB64(b)
			if !ok {
				return
			}
			for _, f := range c.scan(d, false) {
				if f.Kind == model.KindSecret && f.Value != "" {
					f.Category += b64Suffix
					out = append(out, f)
					K[b] = true
				}
			}
		})
	}

	// ciplak base64 literal'ler: sadece bilinen formatlar
	if c.known == nil {
		return out
	}
	n := 0
	b64Literals(raw, func(lit []byte) {
		if n >= maxB64Lits || len(lit) > maxB64Len {
			return
		}
		b := string(lit)
		if seen["call "+b] || seen["lit "+b] || K[b] {
			return
		}
		seen["lit "+b] = true
		n++
		d, ok := decodeB64(b)
		if !ok {
			return
		}
		for _, k := range c.knownKeys(d) {
			if strings.Contains(k, "PRIVATE KEY") && !pemBody.Match(stripCRLF(d)) {
				continue
			}
			K[b] = true
			out = append(out, model.Finding{Kind: model.KindSecret, Category: KnownType(k) + b64Suffix, Level: model.LevelHigh, Value: k})
		}
	})
	return out
}

// decodeB64 standart / URL-guvenli, dolgulu / dolgusuz base64 cozer. ok: sonuc bos degil ve
// yazdirilabilir metin (UTF-8, kontrol karakteri yok; \t \n \r serbest).
func decodeB64(s string) ([]byte, bool) {
	t := strings.TrimRight(s, "=")
	var d []byte
	var err error
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if d, err = enc.DecodeString(t); err == nil {
			break
		}
	}
	if err != nil || len(d) == 0 || !utf8.Valid(d) {
		return nil, false
	}
	for _, r := range string(d) {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f || r == utf8.RuneError {
			return nil, false
		}
	}
	return d, true
}
