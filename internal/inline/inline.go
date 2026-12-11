// Package inline HTML sayfasindaki gomulu <script> bloklarini cikarir.
//
// Katana sayfalari zaten indiriyor; gong bu govdeleri ek istek atmadan tarar. Boylece
// sadece HTML'de duran bilgiler de rapora girer:
//
//   - <script>window.__CONFIG__ = {apiBase: "/api/v3", stripeKey: ".."}</script>
//   - <script id="__NEXT_DATA__" type="application/json">{"props":..}</script>
//   - Nuxt (window.__NUXT__), Angular TransferState, Redux __INITIAL_STATE__ ...
//
// src'li script'ler atlanir (dis JS zaten crawl'da ayri URL olarak bulunur), JSON-LD de
// atlanir (schema.org meta verisi: sadece sayfa URL'leri, gurultu).
package inline

import (
	"bytes"
	"strings"

	"golang.org/x/net/html"
)

// Script sayfadaki tek bir gomulu blok.
type Script struct {
	Body []byte
	Type string // script type ozniteligi (kucuk harf; bos = JS)
}

// MaxScripts sayfa basina en fazla blok (bozuk / dev sayfalarda koruma).
const MaxScripts = 500

// Scripts HTML'deki gomulu script bloklarini sirasiyla dondurur. minSize'dan kisa (bosluk
// kirpildikten sonra) bloklar atlanir.
func Scripts(page []byte, minSize int) []Script {
	if !containsFold(page, "<script") {
		return nil
	}
	var out []Script
	z := html.NewTokenizer(bytes.NewReader(page))
	for len(out) < MaxScripts {
		switch z.Next() {
		case html.ErrorToken:
			return out
		case html.StartTagToken:
			name, hasAttr := z.TagName()
			if string(name) != "script" {
				continue
			}
			typ, src := "", false
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				switch string(k) {
				case "src":
					src = len(bytes.TrimSpace(v)) > 0
				case "type":
					typ = strings.ToLower(strings.TrimSpace(string(v)))
				}
			}
			if z.Next() != html.TextToken { // bos script: <script></script>
				continue
			}
			if src || typ == "application/ld+json" {
				continue
			}
			body := bytes.TrimSpace(z.Text())
			if len(body) < minSize {
				continue
			}
			out = append(out, Script{Body: append([]byte(nil), body...), Type: typ})
		}
	}
	return out
}

// containsFold ASCII buyuk/kucuk harf duyarsiz arama (sayfayi kopyalamadan).
func containsFold(b []byte, sub string) bool {
	n := len(sub)
	for i := 0; i+n <= len(b); i++ {
		if b[i] == '<' && strings.EqualFold(string(b[i:i+n]), sub) {
			return true
		}
	}
	return false
}
