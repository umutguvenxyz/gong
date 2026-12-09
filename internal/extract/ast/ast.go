// Package ast JS'i AST'ye ayristirip regex'in goremedigi bilgiyi cikarir:
//
//   - Baglam: fetch / axios / $.ajax / xhr.open / new WebSocket ... argumani -> "request"
//     (kesin endpoint); import / require / define / export-from -> "import"; .on /
//     addEventListener / emit / addAction ... -> "event".
//   - Parcali yollar: "/api/" + v + "/users" ve `${base}/v2/orders/${id}` tek degere
//     indirilir (degiskenler ${..} yer tutucusu olur).
//
// Kutuphane: github.com/tdewolff/parse/v2/js. Saf Go (cgo yok -> tek binary, capraz
// derleme kolay), ES2020+ ve modulleri destekler, hizli (minify araci icin yazilmis).
// tree-sitter cgo gerektirir; esbuild'in ayristiricisi "internal" paket oldugu icin disaridan
// kullanilamaz.
//
// Degerler regex cikaricisinin urettigi bicimdedir: string'in HAM ici (kacislar cozulmez),
// sadece \/ ve / -> / (regex.Preprocess ile ayni). Boylece ayni deger iki yoldan da ayni
// gorunur ve baglam dogrudan eslesir.
package ast

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Result bir dosyanin AST analizi.
type Result struct {
	Imports  map[string]bool // import / require / define / export-from argumanlari
	Events   map[string]bool // olay / hook adlari
	Requests map[string]bool // istek URL'si olarak kullanilan degerler
	Joined   []string        // birlestirilmis yollar ("/api/${v}/users"): regex bunlari goremez
}

// Analyze kaynak kodu ayristirir. Hata: ayristirilamadi (cagiran regex sonucuyla devam eder).
func Analyze(src []byte) (res *Result, err error) {
	defer func() { // ayristiricidaki beklenmedik bir panik taramayi durdurmasin
		if r := recover(); r != nil {
			res, err = nil, fmt.Errorf("ayristirici panik: %v", r)
		}
	}()
	tree, err := js.Parse(parse.NewInputBytes(src), js.Options{})
	if err != nil {
		return nil, err
	}
	w := &walker{
		res:    &Result{Imports: map[string]bool{}, Events: map[string]bool{}, Requests: map[string]bool{}},
		joined: map[string]bool{},
		done:   map[*js.BinaryExpr]bool{},
	}
	js.Walk(w, tree)
	return w.res, nil
}

type walker struct {
	res    *Result
	joined map[string]bool
	done   map[*js.BinaryExpr]bool // bir ust toplamanin parcasi olarak islenmis "+" dugumleri
}

// istek yapan fonksiyonlar / metotlar
var (
	requestFuncs   = set("fetch", "ajax", "getJSON", "sendBeacon", "$http", "axios", "ky", "superagent", "got")
	requestMethods = set("get", "post", "put", "patch", "delete", "head", "options", "request", "del")
	requestOwners  = set("axios", "$", "jQuery", "$http", "http", "httpClient", "HttpClient", "client", "api", "request",
		"superagent", "ky", "got", "instance", "service")
	requestCtors = set("WebSocket", "EventSource", "Worker", "SharedWorker")
	eventMethods = set("on", "off", "one", "once", "trigger", "triggerHandler", "addEventListener", "removeEventListener",
		"emit", "$emit", "$on", "$off", "$once", "subscribe", "publish", "addAction", "addFilter", "doAction",
		"applyFilters", "removeAction", "removeFilter", "hasAction", "hasFilter", "dispatchEvent")
	httpMethodRe = regexp.MustCompile(`^(?i:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$`)
)

func set(s ...string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, x := range s {
		m[x] = true
	}
	return m
}

func (w *walker) Enter(n js.INode) js.IVisitor {
	switch x := n.(type) {
	case *js.ImportStmt:
		w.addImport(x.Module)
	case *js.ExportStmt:
		w.addImport(x.Module)
	case *js.CallExpr:
		w.call(x)
	case *js.NewExpr:
		name := calleeName(x.X)
		if x.Args != nil && len(x.Args.List) > 0 {
			switch {
			case requestCtors[name]:
				w.request(x.Args.List[0].Value)
			case name == "CustomEvent" || name == "Event":
				if s, ok := stringValue(x.Args.List[0].Value); ok {
					w.res.Events[s] = true
				}
			}
		}
	case *js.BinaryExpr:
		// alt toplamalar ayrica birlestirilmez ("/api/" + v tek basina bir deger degil)
		if x.Op == js.AddToken && !w.done[x] {
			if v, ok := w.render(x); ok && strings.Contains(v, "${") {
				w.join(v)
			}
		}
	case *js.TemplateExpr:
		if x.Tag == nil {
			if v, ok := templateValue(x); ok && strings.Contains(v, "${") {
				w.join(v)
			}
		}
	}
	return w
}

func (w *walker) Exit(js.INode) {}

func (w *walker) addImport(mod []byte) {
	if len(mod) >= 2 {
		w.res.Imports[string(norm(mod[1:len(mod)-1]))] = true
	}
}

func (w *walker) join(v string) {
	if !w.joined[v] && joinableRe.MatchString(v) && strings.Contains(v, "/") {
		w.joined[v] = true
		w.res.Joined = append(w.res.Joined, v)
	}
}

// joinableRe: birlesik deger API_RE'nin izin verdigi karakterlerden olusmali (bosluk, virgul
// iceren metin birlestirmeleri endpoint degil).
var joinableRe = regexp.MustCompile(`^[A-Za-z0-9_~.%/?=&+:@!$#{}-]+$`)

func (w *walker) call(x *js.CallExpr) {
	args := x.Args.List
	name := calleeName(x.X)
	owner := calleeOwner(x.X)
	switch {
	case isImportCallee(x.X) || name == "require" && owner == "":
		if len(args) > 0 {
			if s, ok := stringValue(args[0].Value); ok {
				w.res.Imports[s] = true
			}
			w.importArray(args[0].Value)
		}
	case name == "define" && owner == "":
		for _, a := range args {
			w.importArray(a.Value)
		}
	case eventMethods[name] && owner != "" && len(args) > 0:
		if s, ok := stringValue(args[0].Value); ok {
			w.res.Events[s] = true
		}
	}
	if len(args) == 0 {
		return
	}
	switch {
	case requestFuncs[name] && (owner == "" || name != "axios"):
		w.request(args[0].Value)
	case requestMethods[name] && requestOwners[owner]:
		w.request(args[0].Value)
	case name == "open" && owner != "" && len(args) >= 2:
		if m, ok := stringValue(args[0].Value); ok && httpMethodRe.MatchString(m) {
			w.request(args[1].Value)
		}
	}
}

// importArray: define(["a","b"], f) / require(["a"]) dizileri.
func (w *walker) importArray(e js.IExpr) {
	if arr, ok := e.(*js.ArrayExpr); ok {
		for _, el := range arr.List {
			if s, ok := stringValue(el.Value); ok {
				w.res.Imports[s] = true
			}
		}
	}
}

// request bir istek argumanindan URL degerini kaydeder: dogrudan deger ya da {url: X}.
func (w *walker) request(e js.IExpr) {
	if obj, ok := e.(*js.ObjectExpr); ok {
		for _, p := range obj.List {
			if p.Name != nil && !p.Spread && (propName(p.Name) == "url" || propName(p.Name) == "uri") {
				w.request(p.Value)
			}
		}
		return
	}
	if v, ok := w.render(e); ok && v != "" {
		w.res.Requests[v] = true
		if strings.Contains(v, "${") {
			w.join(v)
		}
	}
}

// render bir ifadeyi deger bicimine cevirir: string -> ham ici, template -> ici, a + b ->
// birlesim, diger ifadeler -> ${ad}. En az bir string parcasi yoksa ok=false.
func (w *walker) render(e js.IExpr) (string, bool) {
	switch x := e.(type) {
	case *js.LiteralExpr:
		if x.TokenType == js.StringToken {
			s, _ := stringValue(x)
			return s, true
		}
	case *js.TemplateExpr:
		if x.Tag == nil {
			return templateValue(x)
		}
	case *js.GroupExpr:
		return w.render(x.X)
	case *js.BinaryExpr:
		if x.Op == js.AddToken {
			w.done[x] = true
			l, lok := w.render(x.X)
			r, rok := w.render(x.Y)
			if !lok && !rok {
				return "", false
			}
			if !lok {
				l = placeholder(x.X)
			}
			if !rok {
				r = placeholder(x.Y)
			}
			return l + r, true
		}
	}
	return "", false
}

var simpleExprRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)

// placeholder string olmayan bir ifadenin yer tutucusu: ${id}, ${this.base}; karmasik
// ifadeler ${expr}.
func placeholder(e js.IExpr) string {
	s := strings.NewReplacer("(", "", ")", "").Replace(e.String())
	if simpleExprRe.MatchString(s) && len(s) <= 40 {
		return "${" + s + "}"
	}
	return "${expr}"
}

// templateValue tag'siz template literal'in degeri: `${base}/v2/${id}` -> ${base}/v2/${id}.
func templateValue(t *js.TemplateExpr) (string, bool) {
	var b strings.Builder
	for _, p := range t.List {
		v := p.Value
		if len(v) > 0 && (v[0] == '`' || v[0] == '}') {
			v = v[1:]
		}
		v = bytes.TrimSuffix(v, []byte("${"))
		b.Write(norm(v))
		b.WriteString(placeholder(p.Expr))
	}
	tail := t.Tail
	if len(tail) > 0 && (tail[0] == '`' || tail[0] == '}') {
		tail = tail[1:]
	}
	b.Write(norm(bytes.TrimSuffix(tail, []byte("`"))))
	return b.String(), true
}

// stringValue string literal'in ham ici (tirnaksiz, \/ -> /).
func stringValue(e js.IExpr) (string, bool) {
	switch x := e.(type) {
	case *js.LiteralExpr:
		if x.TokenType == js.StringToken && len(x.Data) >= 2 {
			return string(norm(x.Data[1 : len(x.Data)-1])), true
		}
	case *js.TemplateExpr:
		if x.Tag == nil && len(x.List) == 0 {
			return templateValue(x)
		}
	}
	return "", false
}

// norm regex.Preprocess'in kacis cozumu: \/ ve / -> /.
func norm(b []byte) []byte {
	if !bytes.Contains(b, []byte(`\`)) {
		return b
	}
	b = bytes.ReplaceAll(b, []byte(`\/`), []byte("/"))
	b = bytes.ReplaceAll(b, []byte(`/`), []byte("/"))
	return bytes.ReplaceAll(b, []byte(`/`), []byte("/"))
}

func propName(p *js.PropertyName) string {
	if p.Computed != nil {
		return ""
	}
	d := p.Literal.Data
	if p.Literal.TokenType == js.StringToken && len(d) >= 2 {
		d = d[1 : len(d)-1]
	}
	return string(d)
}

// calleeName cagrilan fonksiyonun son adi: fetch, axios.get -> get, window.fetch -> fetch.
func calleeName(e js.IExpr) string {
	switch x := e.(type) {
	case *js.Var:
		return string(x.Data)
	case *js.DotExpr:
		return x.Y.String()
	case *js.GroupExpr:
		return calleeName(x.X)
	}
	return ""
}

// calleeOwner metodun sahibi: axios.get -> axios, this.http.get -> http, $.ajax -> $.
func calleeOwner(e js.IExpr) string {
	switch x := e.(type) {
	case *js.DotExpr:
		return calleeName(x.X)
	case *js.GroupExpr:
		return calleeOwner(x.X)
	}
	return ""
}

func isImportCallee(e js.IExpr) bool {
	l, ok := e.(*js.LiteralExpr)
	return ok && l.TokenType == js.ImportToken
}
