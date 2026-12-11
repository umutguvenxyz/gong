package extract

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// --- Next.js sayfa listesi -----------------------------------------------------------------
//
// _buildManifest.js: self.__BUILD_MANIFEST = {..., sortedPages: ["/", "/admin/[id]", ...]}
// Uygulamanin TUM sayfalari (gezilmemis olanlar dahil) burada durur. AST gerekmez.

var sortedPagesRe = regexp.MustCompile(`["']?sortedPages["']?\s*:\s*\[`)

// nextInternal Next.js'in ic sayfalari: manifest dosyasinda "next-ic" gurultusu.
var nextInternal = map[string]bool{"/_app": true, "/_error": true, "/_document": true}

func nextRoutes(raw []byte) []string {
	if !bytes.Contains(raw, []byte("__BUILD_MANIFEST")) {
		return nil
	}
	var out []string
	for _, loc := range sortedPagesRe.FindAllIndex(raw, -1) {
		for _, v := range stringArray(raw[loc[1]:]) {
			switch {
			case !strings.HasPrefix(v, "/"), nextInternal[v]:
			default:
				out = append(out, v)
			}
		}
	}
	return out
}

// stringArray "[" sonrasindan "]"e kadar tirnakli string elemanlarini okur. Yollarin icindeki
// "[id]" gibi koseli parantezler tirnak icinde oldugu icin diziyi bitirmez.
func stringArray(b []byte) []string {
	var out []string
	for i := 0; i < len(b) && len(out) < 100000; {
		switch c := b[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(b) && b[j] != c {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(b) {
				return out
			}
			out = append(out, string(b[i+1:j]))
			i = j + 1
		default: // "]" ya da string olmayan eleman: dizi bitti
			return out
		}
	}
	return out
}

// --- GraphQL operasyonlari -----------------------------------------------------------------
//
// Iki bicim:
//   - metin: gql`query GetUser($id: ID!) {..}`, "mutation DeleteUser { .. }"
//   - derlenmis (graphql-tag / Apollo, uretim bundle'larinda yaygin):
//     {kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"DeleteUser"}}
//
// Metin biciminde ad'dan sonra "{" ya da "($" sart: "query failed (" gibi duz metin sayilmaz.

// Hiz: derlenmis bicim sadece "OperationDefinition" gecen dosyada aranir; metin biciminde
// anahtar kelime bytes.Index ile bulunur, oncesinde tirnak aranir, regex sadece pencerede.
var (
	gqlTextRe = regexp.MustCompile(`^(?:\s|\\[nrt])+([A-Za-z_][A-Za-z0-9_]*)(?:\s|\\[nrt])*(?:\{|\((?:\s|\\[nrt])*\$)`)
	gqlASTRe  = regexp.MustCompile(`["']?operation["']?\s*:\s*["'](query|mutation|subscription)["']\s*,\s*["']?name["']?\s*:\s*\{\s*["']?kind["']?\s*:\s*["']Name["']\s*,\s*["']?value["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
	gqlOps    = []string{"query", "mutation", "subscription"}
)

func graphQL(raw []byte) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	add := func(op, name string) {
		v := op + " " + name
		if !seen[v] {
			seen[v] = true
			out = append(out, model.Finding{Kind: model.KindGraphQL, Category: op, Level: model.LevelInfo, Value: v})
		}
	}
	if bytes.Contains(raw, []byte("OperationDefinition")) {
		for _, m := range gqlASTRe.FindAllSubmatch(raw, -1) {
			add(string(m[1]), string(m[2]))
		}
	}
	for _, op := range gqlOps {
		w := []byte(op)
		for off := 0; ; {
			i := bytes.Index(raw[off:], w)
			if i < 0 {
				break
			}
			i += off
			off = i + len(w)
			if !quotedBefore(raw, i) {
				continue
			}
			end := off + 300
			if end > len(raw) {
				end = len(raw)
			}
			if m := gqlTextRe.FindSubmatch(raw[off:end]); m != nil {
				add(op, string(m[1]))
			}
		}
	}
	return out
}

// quotedBefore i'den once (bosluk ve \n \t \r kacislari atlanarak) tirnak var mi.
func quotedBefore(raw []byte, i int) bool {
	for j := i - 1; j >= 0 && i-j < 64; j-- {
		switch c := raw[j]; c {
		case '"', '\'', '`':
			return true
		case ' ', '\t', '\n', '\r':
		case 'n', 't', 'r':
			if j > 0 && raw[j-1] == '\\' {
				j--
				continue
			}
			return false
		default:
			return false
		}
	}
	return false
}
