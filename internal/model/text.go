package model

import (
	"bytes"
	"regexp"
	"strings"
)

// Bu dosyadaki yardimcilar bash surumunde 3-4 yerde kopyalanan kucuk testlerin TEK
// kopyasidir (sicak segment, mutlak URL, query atma ...). Tum paketler buradan kullanir.

// LowerASCII sadece A-Z harflerini kucultur (bash'teki LC_ALL=C tolower ile ayni;
// strings.ToLower Turkce "İ" gibi harfleri de degistirirdi).
func LowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// StripQuery degerin ilk ? ya da # karakterinden sonrasini atar.
func StripQuery(v string) string {
	if i := strings.IndexAny(v, "?#"); i >= 0 {
		return v[:i]
	}
	return v
}

var absURLRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*:)?//`)

// IsAbsURL deger semali (https://, wss://, x-y:) ya da sema-goreli (//host) URL mi?
func IsAbsURL(v string) bool { return absURLRe.MatchString(v) }

// hotSegRe: "sicak" segment. Bu segmentleri tasiyan yollar hicbir sekil / gurultu
// kuraliyla atilmaz ya da etiketlenmez (ilke 4).
var hotSegRe = regexp.MustCompile(`/(api|rest|rpc|ajax|graphql|v[0-9]+|oauth2?|auth|login|admin|upload|download|export|import|internal|debug|swagger|actuator)/`)

// HotPath yol (query'siz) bir sicak segment iceriyor mu? Segmentler / _ ve - ile ayrilir:
// "/tr/api/x", "admin_panel", "user-upload" -> evet.
func HotPath(p string) bool { return hotSegRe.MatchString(SegPath(p)) }

// SegPath, "/" + kucuk harf yol + "/" ve _ - -> / donusumu (segment testleri icin).
func SegPath(p string) string {
	s := "/" + LowerASCII(p) + "/"
	return strings.NewReplacer("_", "/", "-", "/").Replace(s)
}

// HasNonASCII 0x80 ve ustu bayt var mi (bash: [\200-\377]).
func HasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// PadRight awk'taki printf "%-Ns" gibi BAYT sayisina gore saga bosluk ekler
// (fmt %-Ns rune sayar; Turkce karakterli degerlerde hizalama bash'ten farkli olurdu).
func PadRight(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

// GrepO, "grep -o" davranisi: icerigi satirlara boler ve her satirdaki tum ortusmeyen
// eslesmeleri sirayla dondurur. re Longest() (POSIX en-uzun) modunda olmali. Satir satir
// calismak onemli: [[:space:]] / [^"] gibi siniflar grep'te satir sonunu asamaz.
func GrepO(re *regexp.Regexp, data []byte, fn func(m []byte)) {
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		if len(line) == 0 {
			continue
		}
		for _, loc := range re.FindAllIndex(line, -1) {
			if loc[1] > loc[0] {
				fn(line[loc[0]:loc[1]])
			}
		}
	}
}

// CompileGrep bir ERE'yi (grep -E) Go regexp'e cevirir: leftmost-longest eslesme;
// icase = grep -i.
func CompileGrep(expr string, icase bool) (*regexp.Regexp, error) {
	if icase {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	re.Longest()
	return re, nil
}

// MustGrep CompileGrep'in paket seviyesinde kullanilan panik'li hali.
func MustGrep(expr string, icase bool) *regexp.Regexp {
	re, err := CompileGrep(expr, icase)
	if err != nil {
		panic(err)
	}
	return re
}
