// Package ignore .gongignore kurallarini okur: bilinen yanlis pozitifleri SUSTURUR.
//
// Bulgular silinmez; "gongignore" gurultu etiketi alir (metin raporda gizli, --noise ile
// gorunur, JSON'da "noise": "gongignore"). Boylece neyin bastirildigi her zaman izlenebilir.
//
// Bicim (satir basina bir kural; # yorum, bos satir yok sayilir):
//
//	regex                      her turde degere uygulanir
//	secret: regex              sadece secret
//	secret/atama: regex        sadece "atama" kategorisindeki secret'lar
//	endpoint: ^/static/        endpoint (websocket, cloud, sensitive_file, graphql da olur)
//
// Regex Go sozdizimindedir ve degerin HERHANGI bir yerinde eslesir (tam eslesme icin ^...$).
package ignore

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

// Label susturulan bulgunun gurultu etiketi.
const Label = "gongignore"

// Rule tek bir kural.
type Rule struct {
	Kind     model.Kind // "" = her tur
	Category string     // "" = her kategori
	Re       *regexp.Regexp
	Line     int
}

// List kurallar.
type List struct {
	Path  string
	Rules []Rule
}

var kinds = map[string]model.Kind{
	"secret": model.KindSecret, "endpoint": model.KindEndpoint, "websocket": model.KindWebSocket,
	"cloud": model.KindCloud, "sensitive_file": model.KindSensitive, "sensitive": model.KindSensitive,
	"hassas": model.KindSensitive, "graphql": model.KindGraphQL,
}

var prefixRe = regexp.MustCompile(`^([a-z_]+)(?:/([^:\s]+))?:\s+`)

// Load dosyayi okur. Dosya yoksa: required=false ise bos liste (varsayilan .gongignore),
// required=true ise hata (kullanici acikca verdi).
func Load(path string, required bool) (*List, error) {
	l := &List{Path: path}
	if path == "" {
		return l, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !required {
			return l, nil
		}
		return nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r := Rule{Line: n}
		if m := prefixRe.FindStringSubmatch(line); m != nil {
			if k, ok := kinds[m[1]]; ok {
				r.Kind, r.Category = k, m[2]
				line = line[len(m[0]):]
			}
		}
		re, err := regexp.Compile(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: gecersiz regex: %v", path, n, err)
		}
		r.Re = re
		l.Rules = append(l.Rules, r)
	}
	return l, sc.Err()
}

// Match bulgu bir kurala uyuyor mu.
func (l *List) Match(f model.Finding) bool {
	if l == nil {
		return false
	}
	for _, r := range l.Rules {
		if r.Kind != "" && r.Kind != f.Kind {
			continue
		}
		if r.Category != "" && r.Category != f.Category {
			continue
		}
		if r.Re.MatchString(f.Value) {
			return true
		}
	}
	return false
}

// Apply eslesen (henuz gurultu olmayan) bulgulari etiketler; etiketlenen sayisini dondurur.
func (l *List) Apply(fs []model.Finding) int {
	if l == nil || len(l.Rules) == 0 {
		return 0
	}
	n := 0
	for i := range fs {
		if fs[i].Noise == "" && l.Match(fs[i]) {
			fs[i].Noise = Label
			n++
		}
	}
	return n
}
