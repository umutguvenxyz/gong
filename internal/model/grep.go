package model

import (
	"bytes"
	"regexp"
	"sort"
	"strings"
)

// Grep, cok dalli (a|b|c|...) bir ERE icin hizli grep -o motorudur.
//
// Go'nun regexp motoru (NFA) her baytta TUM dallari dener: 50 dalli SECRET_RE, 9 dalliya gore
// ~15 kat yavastir. Grep ifadeyi ust duzey "|"lerden boler:
//
//   - sabit onekli dallar (AKIA.., ghp_.., sk-ant-..): onek bytes.Index ile aranir, dal
//     sadece o konumda (^ capali) calistirilir;
//   - oneksiz dallar ([0-9a-f]{32}-us..): kendi aralarinda tek regex olarak tum veride.
//
// Adaylar grep -o kuraliyla birlestirilir: satir icinde en soldaki, ayni baslangicta en uzun,
// cakismasiz. Sonuc tum ifadenin GrepO'suyla aynidir (bkz. testler).
type Grep struct {
	parts []grepPart
	rest  *regexp.Regexp // oneksiz dallar (nil = yok)
}

type grepPart struct {
	prefix []byte
	re     *regexp.Regexp // ^(?:dal), leftmost-longest
}

// minPrefix bundan kisa onekler hizlandirmaz (cok sik gecer): dal oneksizlere katilir.
const minPrefix = 2

// NewGrep ifadeyi derler. icase=true ise bolme yapilmaz (onek aramasi harf duyarli).
func NewGrep(expr string, icase bool) (*Grep, error) {
	if _, err := CompileGrep(expr, icase); err != nil {
		return nil, err
	}
	branches := []string{expr}
	if !icase {
		branches = splitTop(expr)
	}
	g := &Grep{}
	var rest []string
	for _, b := range branches {
		re, err := regexp.Compile(b)
		if err != nil { // tek basina derlenmeyen dal (olmamali): hepsini birlikte calistir
			g.parts, rest = nil, []string{expr}
			break
		}
		p, _ := re.LiteralPrefix()
		if len(p) < minPrefix || icase {
			rest = append(rest, b)
			continue
		}
		g.parts = append(g.parts, grepPart{prefix: []byte(p), re: MustGrep("^(?:"+b+")", false)})
	}
	if len(rest) > 0 {
		e := "(?:" + strings.Join(rest, ")|(?:") + ")"
		re, err := CompileGrep(e, icase)
		if err != nil {
			return nil, err
		}
		g.rest = re
	}
	return g, nil
}

// splitTop ifadeyi ust duzey "|"lerden boler (parantez, [..] sinifi ve \ kacislari icindeki
// "|" bolmez).
func splitTop(expr string) []string {
	var out []string
	depth, start := 0, 0
	inClass := false
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; {
		case c == '\\':
			i++
		case inClass:
			if c == ']' {
				inClass = false
			}
		case c == '[':
			inClass = true
			// "[]..]" ve "[^]..]": ilk ] sinifin parcasi
			if i+1 < len(expr) && expr[i+1] == '^' {
				i++
			}
			if i+1 < len(expr) && expr[i+1] == ']' {
				i++
			}
			// [:alpha:] gibi POSIX siniflari
			for j := i + 1; j+1 < len(expr) && expr[j] == '[' && expr[j+1] == ':'; {
				k := strings.Index(expr[j:], ":]")
				if k < 0 {
					break
				}
				i = j + k + 1
				j = i + 1
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			out = append(out, expr[start:i])
			start = i + 1
		}
	}
	return append(out, expr[start:])
}

type span struct{ s, e int }

// Each data'daki eslesmeleri grep -o sirasiyla fn'e verir.
//
// Onekli dallarin adaylari kesindir (her onek konumunda dal denenir). Oneksiz dallar ise
// "pos'tan sonraki ilk eslesme" olarak gerektikce aranir: boylece secilmeyen bir adayin
// golgesindeki eslesme kaybolmaz.
func (g *Grep) Each(data []byte, fn func(m []byte)) {
	if len(g.parts) == 0 {
		GrepO(g.rest, data, fn)
		return
	}
	var c []span
	for _, p := range g.parts {
		for off := 0; off < len(data); {
			i := bytes.Index(data[off:], p.prefix)
			if i < 0 {
				break
			}
			i += off
			off = i + 1
			end := len(data)
			if j := bytes.IndexByte(data[i:], '\n'); j >= 0 {
				end = i + j
			}
			if loc := p.re.FindIndex(data[i:end]); loc != nil && loc[1] > 0 {
				c = append(c, span{i, i + loc[1]})
			}
		}
	}
	if len(c) == 0 && g.rest == nil {
		return
	}
	sort.Slice(c, func(i, j int) bool {
		if c[i].s != c[j].s {
			return c[i].s < c[j].s
		}
		return c[i].e > c[j].e
	})
	ci := 0
	for ls := 0; ls < len(data); {
		le := len(data)
		if j := bytes.IndexByte(data[ls:], '\n'); j >= 0 {
			le = ls + j
		}
		line := data[ls:le]
		pos := ls
		rest := span{-1, -1} // onbellek: pos'tan sonraki ilk oneksiz eslesme (s < 0: yok / bilinmiyor)
		restDone := g.rest == nil
		for {
			for ci < len(c) && c[ci].s < pos {
				ci++
			}
			lit := span{-1, -1}
			if ci < len(c) && c[ci].s < le {
				lit = c[ci]
			}
			if !restDone && rest.s < pos {
				rest = span{-1, -1}
				for from := pos - ls; from <= len(line); {
					loc := g.rest.FindIndex(line[from:])
					if loc == nil {
						restDone = true
						break
					}
					if loc[1] > loc[0] {
						rest = span{ls + from + loc[0], ls + from + loc[1]}
						break
					}
					from += loc[0] + 1 // bos eslesme: ilerle
				}
			}
			var pick span
			switch {
			case lit.s < 0 && rest.s < 0:
				pick.s = -1
			case lit.s < 0:
				pick = rest
			case rest.s < 0:
				pick = lit
			case rest.s < lit.s || (rest.s == lit.s && rest.e > lit.e):
				pick = rest
			default:
				pick = lit
			}
			if pick.s < 0 {
				break
			}
			fn(data[pick.s:pick.e])
			pos = pick.e
		}
		ls = le + 1
	}
}
