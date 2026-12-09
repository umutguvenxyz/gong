package scope

import (
	"regexp"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
)

var (
	refSchemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)
	httpRe      = regexp.MustCompile(`^https?://`)
	originRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*`)
)

// Join taban URL + referans -> mutlak http(s) URL (bash urljoin). "." ve ".." cozulur,
// referansin query/fragment'i korunur. Referans baska semadaysa (data:, javascript:) ya da
// taban mutlak degilse "" doner.
func Join(base, ref string) string {
	if refSchemeRe.MatchString(ref) {
		if httpRe.MatchString(model.LowerASCII(ref)) {
			return ref
		}
		return ""
	}
	loc := originRe.FindStringIndex(base)
	if loc == nil {
		return ""
	}
	org, bp := base[:loc[1]], model.StripQuery(base[loc[1]:])
	if strings.HasPrefix(ref, "//") {
		return org[:strings.Index(org, ":")] + ":" + ref
	}
	q := ""
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		q, ref = ref[i:], ref[:i]
	}
	var p string
	if strings.HasPrefix(ref, "/") {
		p = ref
	} else {
		d := bp[:strings.LastIndex(bp, "/")+1]
		if d == "" {
			d = "/"
		}
		p = d + ref
	}
	parts := strings.Split(p, "/")
	var st []string
	for i := 1; i < len(parts); i++ {
		last := i == len(parts)-1
		switch parts[i] {
		case ".":
			if last {
				st = append(st, "")
			}
		case "..":
			if len(st) > 0 {
				st = st[:len(st)-1]
			}
			if last {
				st = append(st, "")
			}
		default:
			st = append(st, parts[i])
		}
	}
	o := ""
	for _, s := range st {
		o += "/" + s
	}
	if o == "" {
		o = "/"
	}
	return org + o + q
}
