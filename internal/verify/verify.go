// Package verify hassas dosya referanslarini (VERIFY=1) kontrol eder.
//
// Varsayilan KAPALI: kapaliyken bu referanslara HIC istek atilmaz. Acikken sadece scope
// icindeki URL'ler, en fazla VERIFY_MAX tane, VERIFY_RATE istek/sn ile kontrol edilir:
// once HEAD; HEAD 2xx ya da desteklenmiyorsa (405/501) "Range: bytes=0-2047" ile GET
// (en fazla 2048 bayt; dosyanin tamami indirilmez, arsivler acilmaz).
//
//	referans     sadece JS'te gecer / 2xx degil / HTML soft-404 / kontrol edilmedi
//	erisilebilir 2xx, HTML degil
//	dogrulandi   2xx + icerik imzasi (zip, gzip, 7z, rar, SQLite, PEM, .env, .git/config, SQL)
package verify

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/umutguvenxyz/gong/internal/fetch"
	"github.com/umutguvenxyz/gong/internal/model"
)

// Durumlar.
const (
	StRef        = "referans"
	StReachable  = "erisilebilir"
	StVerified   = "dogrulandi"
	headMaxBytes = 1 << 40
)

// Rank durum onemi (dogrulandi > erisilebilir > referans).
func Rank(st string) int {
	switch st {
	case StVerified:
		return 3
	case StReachable:
		return 2
	}
	return 1
}

// Outcome tek URL'nin kontrol sonucu.
type Outcome struct {
	Status      string
	HTTP        string // "-" = yok
	ContentType string // "-" = yok
	Length      string // "-" = bilinmiyor
	FinalURL    string // "-" = yok
	Note        string
}

// Unchecked istek atilmadan verilen sonuc.
func Unchecked(note string) Outcome {
	return Outcome{Status: StRef, HTTP: "-", ContentType: "-", Length: "-", FinalURL: "-", Note: note}
}

// One tek URL'yi kontrol eder (bash verify_one).
func One(ctx context.Context, c *fetch.Client, lim *fetch.Limiter, u string) Outcome {
	o := Outcome{Status: StRef}
	h := c.Get(ctx, fetch.Request{URL: u, Method: http.MethodHead, Timeout: 15 * time.Second, MaxSize: headMaxBytes, Limiter: lim})
	code, ct, fin, ln := h.Code, h.ContentType, h.FinalURL, contentLength(h.Header)
	if code == 405 || code == 501 { // HEAD desteklenmiyor: bu yanitin boyut / tipi anlamsiz
		ln, ct = "", ""
	}
	get, html := false, false
	var body []byte
	if h.Err != "" {
		o.Note = redirNote(h)
	} else {
		if (code >= 200 && code < 300) || code == 405 || code == 501 {
			get = true
		} else {
			o.Note = "HTTP " + codeStr(code)
		}
		if code >= 200 && code < 300 && isHTMLType(ct) {
			get, html = false, true
		}
		if get {
			g := c.Get(ctx, fetch.Request{URL: u, Timeout: 15 * time.Second, MaxSize: 2048, Range: "bytes=0-2047", Limiter: lim})
			if g.Err != "" {
				get = false
				o.Note = redirNote(g)
			} else {
				code, fin = g.Code, g.FinalURL
				if g.ContentType != "" {
					ct = g.ContentType
				}
				if ln == "" {
					ln = contentLength(g.Header)
				}
				body = g.Body
			}
		}
		if code >= 200 && code < 300 {
			if !html && get && len(body) > 0 {
				html = fetch.LooksHTML(body)
			}
			if isHTMLType(ct) {
				html = true
			}
			if html {
				o.Note = "HTML (soft-404 / SPA fallback)"
			} else {
				o.Status = StReachable
				if get && len(body) > 0 && SigCheck(body, model.LowerASCII(model.StripQuery(fin))) {
					o.Status = StVerified
				}
			}
		} else if o.Note == "" {
			o.Note = "HTTP " + codeStr(code)
		}
	}
	o.HTTP, o.ContentType, o.Length, o.FinalURL = codeStr(code), dash(ct), dash(ln), dash(fin)
	return o
}

func redirNote(r *fetch.Result) string {
	n := "yonlendirme: " + r.Err
	if r.Location != "" {
		n += " -> " + r.Location
	}
	return n
}

func codeStr(c int) string {
	if c == 0 {
		return "000"
	}
	return strconv.Itoa(c)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func isHTMLType(ct string) bool {
	m := fetch.MediaType(ct)
	return m == "text/html" || m == "application/xhtml+xml"
}

// contentLength son yanittan boyut: Content-Range toplami (206) ya da Content-Length.
func contentLength(h http.Header) string {
	if h == nil {
		return ""
	}
	if cr := h.Get("Content-Range"); cr != "" {
		if i := strings.LastIndex(cr, "/"); i >= 0 && cr[i+1:] != "*" {
			return strings.TrimSpace(cr[i+1:])
		}
	}
	return strings.TrimSpace(h.Get("Content-Length"))
}

var (
	envLineRe = regexp.MustCompile(`(?m)^[A-Z_][A-Z0-9_]*=`)
	sqlRe     = regexp.MustCompile(`(?i)CREATE TABLE|INSERT INTO`)
	gitCoreRe = regexp.MustCompile(`(?m)^\[core\]`)
)

// SigCheck ilk 2 KB'ta uzantiya uygun icerik imzasi var mi. p: kucuk harfli yol.
func SigCheck(b []byte, p string) bool {
	has := func(sfx ...string) bool {
		for _, s := range sfx {
			if strings.HasSuffix(p, s) {
				return true
			}
		}
		return false
	}
	switch {
	case has(".zip", ".jar", ".war", ".xlsx", ".docx", ".odt", ".ods"):
		return bytes.HasPrefix(b, []byte("PK\x03\x04"))
	case has(".gz", ".tgz"):
		return bytes.HasPrefix(b, []byte{0x1f, 0x8b})
	case has(".7z"):
		return bytes.HasPrefix(b, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c})
	case has(".rar"):
		return bytes.HasPrefix(b, []byte("Rar!"))
	case has(".sqlite", ".sqlite3", ".db"):
		return bytes.HasPrefix(b, []byte("SQLite format 3"))
	case has(".pem", ".key", ".crt", ".cer", "/id_rsa", "/id_dsa", "/id_ecdsa", "/id_ed25519"):
		return bytes.Contains(b, []byte("-----BEGIN"))
	case has("/.git/config"):
		return gitCoreRe.Match(b)
	case has("/.env", ".env") || strings.Contains(p, "/.env."):
		return len(envLineRe.FindAll(b, -1)) >= 2
	case has(".sql", ".dump"):
		return sqlRe.Match(b)
	}
	return false
}
