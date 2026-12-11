// Package ast JS'i AST'ye ayristirip regex'in goremedigi bilgiyi cikarir:
//
//   - Baglam: fetch / axios / $.ajax / xhr.open / new WebSocket / new Request / importScripts /
//     window.open / location.href = .. argumani -> "request" (kesin endpoint); import / require /
//     define / export-from -> "import"; .on / addEventListener / emit / addAction ... -> "event".
//   - Rota tablolari: {path: "/admin", component: X} (React Router, Vue Router, Angular) ->
//     "route" (uygulamanin sayfalari; Angular'in "admin/users" bicimine "/" eklenir).
//   - Parcali yollar: "/api/" + v + "/users" ve `${base}/v2/orders/${id}` tek degere
//     indirilir (degiskenler ${..} yer tutucusu olur).
//   - Sabit takibi: const BASE = "/api"; fetch(BASE + "/users") -> /api/users. Sadece TEK
//     kez tanimlanip hic yeniden atanmayan degiskenler cozulur (kapsam dogru: ayni adli baska
//     fonksiyondaki degisken karismaz).
//   - Parcali string'ler: "AK" + "IA..." ve ["sk_","live_.."].join("") -> Strings (secret
//     taramasi icin; regex bu birlesimleri goremez).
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
	Routes   map[string]bool // rota tablosundaki yollar ("/admin/users/:id")
	Joined   []string        // birlestirilmis / cozulmus yollar ("/api/${v}/users"): regex bunlari goremez
	Strings  []string        // tamamen sabit parcali string birlesimleri (secret taramasi icin)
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
	cp := &constPass{decl: map[*js.Var]js.IExpr{}, count: map[*js.Var]int{}, mut: map[*js.Var]bool{}}
	js.Walk(cp, tree)
	consts := make(map[*js.Var]js.IExpr, len(cp.decl))
	for v, e := range cp.decl {
		if cp.count[v] == 1 && !cp.mut[v] {
			consts[v] = e
		}
	}
	w := &walker{
		res: &Result{Imports: map[string]bool{}, Events: map[string]bool{}, Requests: map[string]bool{},
			Routes: map[string]bool{}},
		joined:  map[string]bool{},
		strs:    map[string]bool{},
		done:    map[*js.BinaryExpr]bool{},
		consts:  consts,
		pending: map[*js.Var]bool{},
	}
	js.Walk(w, tree)
	return w.res, nil
}

// --- 1. gecis: sabitler ---------------------------------------------------------------------

// constPass her degiskenin tanimlarini ve yeniden atanip atanmadigini toplar.
type constPass struct {
	decl  map[*js.Var]js.IExpr
	count map[*js.Var]int
	mut   map[*js.Var]bool
}

func (p *constPass) Enter(n js.INode) js.IVisitor {
	switch x := n.(type) {
	case *js.VarDecl:
		for _, b := range x.List {
			v, ok := b.Binding.(*js.Var)
			if !ok {
				continue
			}
			v = root(v)
			p.count[v]++
			if x.InFor || x.InForInOf {
				p.mut[v] = true
			}
			if b.Default != nil {
				p.decl[v] = b.Default
			}
		}
	case *js.BinaryExpr:
		if assignOps[x.Op] {
			if v, ok := x.X.(*js.Var); ok {
				p.mut[root(v)] = true
			}
		}
	case *js.UnaryExpr:
		switch x.Op {
		case js.PreIncrToken, js.PreDecrToken, js.PostIncrToken, js.PostDecrToken:
			if v, ok := x.X.(*js.Var); ok {
				p.mut[root(v)] = true
			}
		}
	}
	return p
}

func (p *constPass) Exit(js.INode) {}

var assignOps = map[js.TokenType]bool{
	js.EqToken: true, js.AddEqToken: true, js.SubEqToken: true, js.MulEqToken: true, js.ExpEqToken: true,
	js.DivEqToken: true, js.ModEqToken: true, js.LtLtEqToken: true, js.GtGtEqToken: true, js.GtGtGtEqToken: true,
	js.BitAndEqToken: true, js.BitOrEqToken: true, js.BitXorEqToken: true, js.AndEqToken: true, js.OrEqToken: true,
	js.NullishEqToken: true,
}

// root ayni degiskenin tum kullanimlarinin ortak isaretcisi.
func root(v *js.Var) *js.Var {
	for v.Link != nil {
		v = v.Link
	}
	return v
}

// --- 2. gecis: analiz ----------------------------------------------------------------------

type walker struct {
	res     *Result
	joined  map[string]bool
	strs    map[string]bool
	done    map[*js.BinaryExpr]bool // bir ust toplamanin parcasi olarak islenmis "+" dugumleri
	consts  map[*js.Var]js.IExpr
	pending map[*js.Var]bool // cozulmekte olan sabitler (dongu korumasi: const a = b + a)
}

// istek yapan fonksiyonlar / metotlar
var (
	requestFuncs   = set("fetch", "ajax", "getJSON", "sendBeacon", "$http", "axios", "ky", "superagent", "got")
	requestMethods = set("get", "post", "put", "patch", "delete", "head", "options", "request", "del")
	requestOwners  = set("axios", "$", "jQuery", "$http", "http", "httpClient", "HttpClient", "client", "api", "request",
		"superagent", "ky", "got", "instance", "service")
	requestCtors = set("WebSocket", "EventSource", "Worker", "SharedWorker", "Request")
	eventMethods = set("on", "off", "one", "once", "trigger", "triggerHandler", "addEventListener", "removeEventListener",
		"emit", "$emit", "$on", "$off", "$once", "subscribe", "publish", "addAction", "addFilter", "doAction",
		"applyFilters", "removeAction", "removeFilter", "hasAction", "hasFilter", "dispatchEvent")
	httpMethodRe = regexp.MustCompile(`^(?i:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$`)
	// rota nesnesinde "path" ile birlikte bulunan anahtarlar (React Router / Vue Router / Angular)
	routeKeys = set("component", "element", "Component", "loadChildren", "loadComponent", "children", "redirectTo",
		"lazy", "canActivate", "canLoad", "canMatch", "resolve", "pathMatch", "components", "beforeEnter",
		"exact", "render", "errorElement", "loader")
	// istemci taban adresi: axios.create({baseURL: "/api"})
	baseURLKeys = set("baseURL", "baseUrl")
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
	case *js.ObjectExpr:
		w.object(x)
	case *js.BinaryExpr:
		switch {
		case x.Op == js.AddToken && !w.done[x]:
			// alt toplamalar ayrica birlestirilmez ("/api/" + v tek basina bir deger degil)
			var st rstate
			if v, ok := w.render(x, &st); ok {
				w.emit(v, &st)
			}
		case x.Op == js.EqToken && isLocation(x.X):
			w.request(x.Y) // location.href = "/x", window.location = "/x"
		}
	case *js.TemplateExpr:
		if x.Tag == nil {
			var st rstate
			if v, ok := w.templateValue(x, &st); ok {
				w.emit(v, &st)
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

// emit render sonucunu degerlendirir: yer tutuculu ya da birden cok parcadan / sabitten
// olusan yol -> Joined; tamamen sabit birlesim -> Strings (secret taramasi).
func (w *walker) emit(v string, st *rstate) {
	if st.holes {
		w.join(v)
		return
	}
	if st.pieces < 2 && !st.subst {
		return // tek string literal: regex zaten goruyor
	}
	w.join(v)
	if n := len(v); n >= 16 && n <= 4096 && !w.strs[v] {
		w.strs[v] = true
		w.res.Strings = append(w.res.Strings, v)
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
var joinableRe = regexp.MustCompile(`^[A-Za-z0-9_~.%/?=&+:@!$#{}\[\]*-]+$`)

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
	case name == "join":
		w.arrayJoin(x)
	}
	if len(args) == 0 {
		return
	}
	switch {
	case requestFuncs[name] && (owner == "" || name != "axios"):
		w.request(args[0].Value)
	case requestMethods[name] && requestOwners[owner]:
		w.request(args[0].Value)
	case name == "importScripts" && owner == "":
		for _, a := range args {
			w.request(a.Value)
		}
	case name == "open" && owner == "window":
		w.request(args[0].Value)
	case (name == "assign" || name == "replace") && owner == "location":
		w.request(args[0].Value)
	case name == "open" && owner != "" && len(args) >= 2:
		if m, ok := stringValue(args[0].Value); ok && httpMethodRe.MatchString(m) {
			w.request(args[1].Value)
		}
	}
}

// arrayJoin ["sk_", "live_", "abc"].join("") -> sabit birlesim (secret parcalama hilesi).
func (w *walker) arrayJoin(x *js.CallExpr) {
	d, ok := x.X.(*js.DotExpr)
	if !ok || len(x.Args.List) != 1 {
		return
	}
	arr, ok := d.X.(*js.ArrayExpr)
	if !ok || len(arr.List) < 2 {
		return
	}
	sep, ok := stringValue(x.Args.List[0].Value)
	if !ok {
		return
	}
	parts := make([]string, 0, len(arr.List))
	for _, el := range arr.List {
		s, ok := stringValue(el.Value)
		if !ok || el.Spread {
			return
		}
		parts = append(parts, s)
	}
	st := rstate{pieces: len(parts)}
	w.emit(strings.Join(parts, sep), &st)
}

// object rota tablosu girdisi ({path, component..}) ve istemci taban adresi ({baseURL}).
func (w *walker) object(o *js.ObjectExpr) {
	var path js.IExpr
	route := false
	for _, p := range o.List {
		if p.Name == nil || p.Spread {
			continue
		}
		switch k := propName(p.Name); {
		case k == "path":
			path = p.Value
		case routeKeys[k]:
			route = true
		case baseURLKeys[k]:
			w.request(p.Value)
		}
	}
	if path == nil || !route {
		return
	}
	s, ok := stringValue(path)
	if !ok || s == "" || s == "*" || s == "**" || strings.HasPrefix(s, "http") {
		return
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if joinableRe.MatchString(s) {
		w.res.Routes[s] = true
		w.join(s)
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
	var st rstate
	if v, ok := w.render(e, &st); ok && v != "" {
		w.res.Requests[v] = true
		if st.holes || st.pieces > 1 || st.subst {
			w.join(v)
		}
	}
}

// rstate bir render isleminin ozeti.
type rstate struct {
	pieces int  // string / template parcasi sayisi
	holes  bool // en az bir ${..} yer tutucusu var
	subst  bool // en az bir sabit degiskenin degeri yerine kondu
	depth  int
}

// render bir ifadeyi deger bicimine cevirir: string -> ham ici, template -> ici, a + b ->
// birlesim, sabit degisken -> degeri, diger ifadeler -> ${ad}. En az bir string parcasi
// yoksa ok=false.
func (w *walker) render(e js.IExpr, st *rstate) (string, bool) {
	switch x := e.(type) {
	case *js.LiteralExpr:
		if x.TokenType == js.StringToken {
			s, _ := stringValue(x)
			st.pieces++
			return s, true
		}
	case *js.TemplateExpr:
		if x.Tag == nil {
			return w.templateValue(x, st)
		}
	case *js.GroupExpr:
		return w.render(x.X, st)
	case *js.Var:
		return w.constValue(x, st)
	case *js.BinaryExpr:
		if x.Op == js.AddToken {
			if st.depth == 0 { // sabit cozumu sirasinda isaretleme: tanimin kendisi de islensin
				w.done[x] = true
			}
			l, lok := w.render(x.X, st)
			r, rok := w.render(x.Y, st)
			if !lok && !rok {
				return "", false
			}
			if !lok {
				l = w.placeholder(x.X, st)
			}
			if !rok {
				r = w.placeholder(x.Y, st)
			}
			return l + r, true
		}
	}
	return "", false
}

// constValue tek tanimli, degismeyen degiskenin string degeri.
func (w *walker) constValue(v *js.Var, st *rstate) (string, bool) {
	r := root(v)
	e, ok := w.consts[r]
	if !ok || w.pending[r] || st.depth > 8 {
		return "", false
	}
	w.pending[r] = true
	st.depth++
	var sub rstate
	sub.depth = st.depth
	s, ok := w.render(e, &sub)
	st.depth--
	delete(w.pending, r)
	if !ok || sub.holes {
		return "", false // yari dinamik sabit: yer tutucu adi (${BASE}) daha okunur
	}
	st.pieces += sub.pieces
	st.subst = true
	return s, true
}

var simpleExprRe = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)

// placeholder string olmayan bir ifadenin yer tutucusu: ${id}, ${this.base}; karmasik
// ifadeler ${expr}.
func (w *walker) placeholder(e js.IExpr, st *rstate) string {
	st.holes = true
	s := strings.NewReplacer("(", "", ")", "").Replace(e.String())
	if simpleExprRe.MatchString(s) && len(s) <= 40 {
		return "${" + s + "}"
	}
	return "${expr}"
}

// templateValue tag'siz template literal'in degeri: `${base}/v2/${id}` -> ${base}/v2/${id};
// sabit degiskenler degerleriyle degistirilir.
func (w *walker) templateValue(t *js.TemplateExpr, st *rstate) (string, bool) {
	var b strings.Builder
	st.pieces++
	for _, p := range t.List {
		v := p.Value
		if len(v) > 0 && (v[0] == '`' || v[0] == '}') {
			v = v[1:]
		}
		v = bytes.TrimSuffix(v, []byte("${"))
		b.Write(norm(v))
		if s, ok := w.render(p.Expr, st); ok {
			b.WriteString(s)
		} else {
			b.WriteString(w.placeholder(p.Expr, st))
		}
	}
	tail := t.Tail
	if len(tail) > 0 && (tail[0] == '`' || tail[0] == '}') {
		tail = tail[1:]
	}
	b.Write(norm(bytes.TrimSuffix(tail, []byte("`"))))
	return b.String(), true
}

// stringValue string literal'in ham ici (tirnaksiz, \/ -> /); yer tutucusuz template de olur.
func stringValue(e js.IExpr) (string, bool) {
	switch x := e.(type) {
	case *js.LiteralExpr:
		if x.TokenType == js.StringToken && len(x.Data) >= 2 {
			return string(norm(x.Data[1 : len(x.Data)-1])), true
		}
	case *js.TemplateExpr:
		if x.Tag == nil && len(x.List) == 0 {
			tail := x.Tail
			if len(tail) >= 2 {
				return string(norm(tail[1 : len(tail)-1])), true
			}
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

// isLocation atama hedefi sayfa adresi mi: location, window.location, document.location,
// location.href, window.location.href.
func isLocation(e js.IExpr) bool {
	switch x := e.(type) {
	case *js.Var:
		return string(x.Data) == "location"
	case *js.DotExpr:
		n, o := calleeName(x), calleeOwner(x)
		return (n == "location" && (o == "window" || o == "document" || o == "self")) || (n == "href" && o == "location")
	}
	return false
}

func isImportCallee(e js.IExpr) bool {
	l, ok := e.(*js.LiteralExpr)
	return ok && l.TokenType == js.ImportToken
}
