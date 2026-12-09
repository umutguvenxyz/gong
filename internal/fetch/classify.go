package fetch

import (
	"fmt"
	"strings"
)

// Status bir indirmenin istatistik sinifi.
type Status string

const (
	StatusOK    Status = "ok"
	StatusSkip  Status = "atla"
	StatusError Status = "hata"
)

// Decision bir JS indirmesinin karari + log satiri.
type Decision struct {
	Status Status
	Log    string // "[dl] ..." satirinin ust kismi (URL haric bicim bash ile ayni)
	Media  string // Content-Type (kucuk harf, ;'siz; yoksa "-")
	JSON   bool   // application/json kabul edildi (log'a not)
}

// Classify indirilen icerigi siniflandirir (bash dl()). Sira:
//
//	cok buyuk -> HATA (baglanti / HTTP != 2xx) -> javascript|ecmascript: JS (icerige bakilmaz)
//	-> text/html ya da ilk 512 baytta <!doctype <html <head <body: HTML (soft-404 / SPA)
//	-> image/ font/ video/ audio/ text/css: JS degil -> json: kabul -> text/plain,
//	octet-stream, bos: kabul -> diger: ilk karakter "<" ise JS degil, degilse kabul.
//	Kabul edilende: MIN_JS_SIZE'dan kucukse "cok kucuk", yorum/bosluk/;{} ise "bos icerik".
func Classify(r *Result, url string, min, max int64) Decision {
	d := Decision{Media: MediaType(r.ContentType)}
	switch r.Err {
	case ErrOutOfScope:
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  scope disina yonlendi -> %s   %s", r.Location, url)
		return d
	case ErrTooMany:
		d.Status, d.Log = StatusError, fmt.Sprintf("    [dl] HATA  cok fazla yonlendirme (>5)     %s", url)
		return d
	}
	size := int64(len(r.Body))
	switch {
	case r.TooBig || size > max:
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  cok buyuk (>%dB)          %s", max, url)
		return d
	case r.Code == 0:
		d.Status, d.Log = StatusError, fmt.Sprintf("    [dl] HATA  baglanti yok / zaman asimi   %s", url)
		return d
	case r.Code < 200 || r.Code > 299:
		d.Status, d.Log = StatusError, fmt.Sprintf("    [dl] HATA  HTTP %03d                    %s", r.Code, url)
		return d
	}
	ct := d.Media
	kind := "other"
	switch {
	case strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript"):
		kind = "js"
	case ct == "text/html" || ct == "application/xhtml+xml":
		kind = "html"
	case strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "font/") || strings.HasPrefix(ct, "video/") ||
		strings.HasPrefix(ct, "audio/") || ct == "text/css" || strings.HasPrefix(ct, "application/font-") ||
		strings.HasPrefix(ct, "application/x-font-"):
		kind = "notjs"
	case strings.Contains(ct, "json"):
		kind = "json"
	case ct == "text/plain" || ct == "application/octet-stream" || ct == "-":
		kind = "sig"
	}
	html := kind != "js" && LooksHTML(r.Body)
	switch {
	case kind == "html" || html:
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  HTML dondu (soft-404 / SPA fallback)  %s  %s", ct, url)
	case kind == "notjs" || (kind == "other" && firstChar(r.Body) == '<'):
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  JS degil (%s)   %s", ct, url)
	case size < min:
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  cok kucuk (%dB)          %s", size, url)
	case size <= 65536 && EmptyJS(r.Body):
		d.Status, d.Log = StatusSkip, fmt.Sprintf("    [dl] ATLA  bos icerik (%dB)         %s", size, url)
	default:
		d.Status, d.JSON = StatusOK, kind == "json"
	}
	return d
}

// firstChar ilk 256 bayttaki ilk bosluk olmayan karakter.
func firstChar(b []byte) byte {
	if len(b) > 256 {
		b = b[:256]
	}
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

// EmptyJS yorumlar (/* */, //) atildiktan sonra sadece bosluk / ; / { } kaliyor mu.
func EmptyJS(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := strings.Index(string(b[i+2:]), "*/")
			if end < 0 {
				return false // kapanmamis yorum: regex de eslesmez, "/" kalir
			}
			i += 2 + end + 1
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '{' || c == '}':
		default:
			return false
		}
	}
	return true
}
