// Package config, gong'un tum ayarlarini tek bir Config yapisinda toplar.
//
// Ayarlar bash surumuyle AYNI adli env degiskenlerinden okunur; CLI bayraklari env'in
// ustune yazar. Her env degiskeni asagidaki Vars tablosunda tanimlidir: hem yukleyici hem
// de -h yardimi bu tablodan uretilir (yardimda eksik ayar kalamaz).
//
// Env kurallari (bash ile ayni):
//
//	ModeEmptyDefault (bash ${X:-v}): tanimsiz ya da bos -> varsayilan
//	ModeUnsetDefault (bash ${X-v}) : sadece tanimsiz -> varsayilan; "" = KAPALI
//	Plus=true                      : "+..." ile baslarsa varsayilana "|" ile EKLENIR
package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Mode bos degerin nasil yorumlanacagidir.
type Mode int

const (
	ModeEmptyDefault Mode = iota // ${X:-v}
	ModeUnsetDefault             // ${X-v}
)

// Var bir env ayaridir.
type Var struct {
	Name    string
	Default string // yardimda gosterilen varsayilan (uzun regex'lerde "...")
	Mode    Mode
	Plus    bool
	Help    string
	Group   string
	def     func() string // gercek varsayilan (nil ise Default)
}

func (v Var) defValue() string {
	if v.def != nil {
		return v.def()
	}
	return v.Default
}

const (
	gCrawl  = "Crawl / indirme"
	gFilter = "JS filtreleri"
	gReport = "Rapor"
	gEP     = "Endpoint"
	gSecret = "Secret"
	gSens   = "Hassas dosya / dogrulama"
	gMap    = "Source map"
	gAST    = "AST"
)

// Vars gong'un okudugu TUM env degiskenleri.
var Vars = []Var{
	{Name: "DEPTH", Default: "2", Group: gCrawl, Help: "katana crawl derinligi (bash surumunde 3; 3+ buyuk sitelerde binlerce istek demek)"},
	{Name: "CONC", Default: "20", Group: gCrawl, Help: "katana: hedef basina es zamanli istek"},
	{Name: "KPAR", Default: "10", Group: gCrawl, Help: "katana: ayni anda taranan hedef sayisi"},
	{Name: "KTIME", Default: "2m", Mode: ModeUnsetDefault, Group: gCrawl, Help: "katana: hedef basina max crawl suresi (30s, 5m, 1h). \"\" ya da 0 = sinirsiz (bash surumunde varsayilan sinirsizdi)"},
	{Name: "DL_JOBS", Default: "32", Group: gCrawl, Help: "paralel indirme sayisi"},
	{Name: "RATE", Default: "0", Group: gCrawl, Help: "saniyede en fazla istek (crawl + indirme + map; 0 = sinirsiz; katana'da 0 -> 150)"},
	{Name: "UA", Default: "Mozilla/5.0 ...", Group: gCrawl, Help: "indirmede kullanilan User-Agent", def: func() string { return DefaultUA }},
	{Name: "PASSIVE", Default: "0", Group: gCrawl, Help: "1 = -w ile ayni (arsiv kaynaklari acik)"},
	{Name: "P_MAXTIME", Default: "10", Group: gCrawl, Help: "pasif (arsiv) URL'ler icin indirme zaman asimi (sn)"},
	{Name: "MIN_JS_SIZE", Default: "20", Group: gCrawl, Help: "bundan kucuk (byte) JS atlanir (\"cok kucuk\"); sadece bosluk / ; / {} / yorum = \"bos icerik\""},
	{Name: "MAX_JS_SIZE", Default: "50000000", Group: gCrawl, Help: "bundan buyuk (byte) JS indirilmez (\"cok buyuk\")"},
	{Name: "INLINE", Default: "1", Group: gCrawl, Help: "0 = crawl edilen HTML sayfalarindaki gomulu <script> / JSON bloklarini tarama (ek istek atmaz)"},
	{Name: "KEEP_JS", Default: "0", Group: gCrawl, Help: "1 = indirilen JS'leri sonuc dosyasinin yanina kaydet (<ad>_js/)"},
	{Name: "BEAUTIFY", Default: "0", Group: gCrawl, Help: "Go surumunde ANLAMSIZ (kabul edilir, yok sayilir): bulgular beautify'dan bagimsizdir"},
	{Name: "BEAUTIFY_MAX", Default: "3000000", Group: gCrawl, Help: "Go surumunde anlamsiz (bash uyumlulugu icin kabul edilir)"},

	{Name: "VENDOR_RE", Default: "jquery|bootstrap|...", Mode: ModeEmptyDefault, Plus: true, Group: gFilter, Help: "dosya adinda bu regex gecerse JS atlanir (\"+\" ile baslarsa eklenir)", def: func() string { return DefaultVendorRE }},
	{Name: "VENDOR_PATH_RE", Default: "/wp-includes/js/|...", Mode: ModeUnsetDefault, Plus: true, Group: gFilter, Help: "URL yolunda bu regex gecerse JS atlanir (WP cekirdegi, populer WP eklentileri, node_modules). \"\" = kapat", def: func() string { return DefaultVendorPathRE }},
	{Name: "INFRA_RE", Default: "/cdn-cgi/|...", Mode: ModeUnsetDefault, Plus: true, Group: gFilter, Help: "altyapi / CDN / bot-koruma JS'leri indirilmez (Cloudflare, Imperva, Akamai, F5 ...). \"\" = kapat", def: func() string { return DefaultInfraRE }},

	{Name: "GURULTU", Default: "0", Group: gReport, Help: "1 = gurultu bulgulari metin rapora da yaz ([gurultu:<kural>]); JSON'da her zaman \"noise\" ile var"},
	{Name: "KATLA_ESIK", Default: "25", Group: gReport, Help: "ayni JS'te ayni kaliptan (views/**/*.html; dil: ./{lang}/*.json -> 3) bu sayidan fazla endpoint varsa katlanir. 0 = kapali"},
	{Name: "KATLA_ORNEK", Default: "10", Group: gReport, Help: "katlanan kaliptan metne yazilan ornek sayisi (tam liste JSON'da)"},
	{Name: "JSON", Default: "1", Group: gReport, Help: "0 = <ad>.json yazma"},
	{Name: "SARIF", Default: "0", Group: gReport, Help: "1 = <ad>.sarif da yaz (GitHub code scanning / CI; secret, hassas dosya, bulut, graphql, source map)"},
	{Name: "DIFF", Default: "", Group: gReport, Help: "onceki taramanin JSON'u: onda olmayan bulgular [yeni] etiketlenir (JSON: \"new\": true)"},
	{Name: "IGNORE_FILE", Default: ".gongignore", Mode: ModeUnsetDefault, Group: gReport, Help: "susturma kurallari (satir basina [tur[/kategori]: ]regex); eslesen bulgu [gurultu:gongignore] olur. \"\" = kapat"},

	{Name: "API_RE", Default: "...", Mode: ModeEmptyDefault, Group: gEP, Help: "endpoint aday regex'i (genis yakalama; tirnakli yol/URL + eski api desenleri)", def: func() string { return DefaultAPIRE }},
	{Name: "NOISE_RE", Default: "...", Mode: ModeEmptyDefault, Group: gEP, Help: "endpoint adayi bu regex'e uyarsa atilir (3rd-party, statik dosya, MIME ...)", def: func() string { return DefaultNoiseRE }},
	{Name: "SCOPE_ONLY", Default: "1", Group: gEP, Help: "1 = rapordaki mutlak URL'ler sadece hedef domain(ler)e aitse kalir. 0 = kapat"},
	{Name: "CLOUD_RE", Default: "(^|\\.)(firebaseio\\.com|...)$", Mode: ModeUnsetDefault, Group: gEP, Help: "scope disi olsa da TUTULAN bulut hostlari (bolum 3). \"\" = kapat", def: func() string { return DefaultCloudRE }},
	{Name: "STRICT", Default: "1", Group: gEP, Help: "1 = ek gurultu ayiklama + etiketleme (endpoint ve secret). 0 = kapat"},
	{Name: "MODULE_NS_RE", Default: "esri|dojo|...", Mode: ModeUnsetDefault, Plus: true, Group: gEP, Help: "STRICT=1'de modul sayilan kutuphane ad alanlari. \"\" = kapat, \"+\" ile eklenir", def: func() string { return DefaultModuleNSRE }},

	{Name: "SECRET_RE", Default: "AKIA..|AIza..|ghp_..|JWT|PEM", Mode: ModeEmptyDefault, Group: gSecret, Help: "bilinen formatli anahtar regex'i ([yuksek])", def: func() string { return DefaultSecretRE }},
	{Name: "SECRET_ASSIGN_RE", Default: "...", Mode: ModeEmptyDefault, Group: gSecret, Help: "isim = \"deger\" atama aday regex'i (seviye isim + deger ile belirlenir)", def: func() string { return DefaultSecretAssignRE }},
	{Name: "SECRET_ROOTS", Default: "key|secret|token|...", Mode: ModeUnsetDefault, Plus: true, Group: gSecret, Help: "secret ADI sayilan isim kokleri. \"+\" ile eklenir, \"\" = hic kok yok", def: func() string { return DefaultSecretRoots }},
	{Name: "SECRET_NAME_DENY", Default: "keycode|type|url|id|...", Mode: ModeUnsetDefault, Plus: true, Group: gSecret, Help: "isimde bu parcalar varsa secret adi SAYILMAZ. \"+\" ile eklenir, \"\" = kapali", def: func() string { return DefaultSecretNameDeny }},

	{Name: "SENS_RE", Default: "(gruplar)", Mode: ModeUnsetDefault, Plus: true, Group: gSens, Help: "hassas dosya referansi regex'i (kucuk harfli yola). \"\" = kapat; \"+\" ile eklenir (-> [diger])"},
	{Name: "SENS_DOCS", Default: "1", Group: gSens, Help: "0 = dokuman grubunu (pdf xlsx xls csv docx doc odt ods) kapat"},
	{Name: "VERIFY", Default: "0", Group: gSens, Help: "1 = hassas dosya referanslarini kontrol et (sadece scope ici; HEAD + Range 0-2047)"},
	{Name: "VERIFY_MAX", Default: "200", Group: gSens, Help: "VERIFY=1'de en fazla bu kadar URL kontrol edilir"},
	{Name: "VERIFY_RATE", Default: "5", Group: gSens, Help: "VERIFY=1'de saniyede en fazla istek (0 = sinirsiz)"},

	{Name: "MAX_MAP_SIZE", Default: "100000000", Group: gMap, Help: "bundan buyuk (byte) source map indirilmez / gomulu map cozulmez"},
	{Name: "MAP_GUESS", Default: "0", Group: gMap, Help: "1 = sourceMappingURL'i olmayan JS icin <js_url>.map dene (sadece scope ici)"},
	{Name: "MAP_SKIP_VENDOR", Default: "1", Group: gMap, Help: "0 = map icindeki node_modules/, webpack/*, stil kaynaklarini da tara"},

	{Name: "AST", Default: "1", Group: gAST, Help: "0 = AST analizini kapat (sadece bash ile ayni regex cikarici)"},
	{Name: "AST_MAX", Default: "10000000", Group: gAST, Help: "bundan buyuk (byte) JS AST'ye sokulmaz (regex cikarici yine calisir)"},
}

// Config calisma ayarlarinin tamami.
type Config struct {
	// CLI
	Targets   []string // konumsal argumanlar (hedef / dosya / -)
	Output    string
	Log       bool
	Verbose   bool
	Quiet     bool
	Help      bool
	Version   bool
	ArgString string // rapor basligi / JSON "args": argumanlar bosluklu birlestirilmis

	// crawl / indirme
	Depth, Conc, KPar int
	KTime             time.Duration
	DLJobs            int
	Rate              int
	UA                string
	Passive           bool
	PMaxTime          time.Duration
	MinJSSize         int64
	MaxJSSize         int64
	KeepJS            bool
	Inline            bool

	VendorRE, VendorPathRE, InfraRE string

	// rapor
	Gurultu               bool
	KatlaEsik, KatlaOrnek int
	JSON                  bool
	SARIF                 bool
	Diff                  string
	IgnoreFile            string
	IgnoreExplicit        bool // dosya acikca verildi: yoksa hata

	// endpoint
	APIRE, NoiseRE string
	ScopeOnly      bool
	CloudRE        string
	Strict         bool
	ModuleNSRE     string

	// secret
	SecretRE, SecretAssignRE string
	SecretRoots, SecretDeny  string

	// hassas
	SensRE     string
	SensGroups []SensGroup
	SensDocs   bool
	Verify     bool
	VerifyMax  int
	VerifyRate float64

	// source map
	MaxMapSize    int64
	MapGuess      bool
	MapSkipVendor bool

	// AST
	AST    bool
	ASTMax int64
}

// Getenv env okuma fonksiyonu (testlerde sahte env verilebilir). ok=false: tanimsiz.
type Getenv func(name string) (string, bool)

func lookup(name string) Var {
	for _, v := range Vars {
		if v.Name == name {
			return v
		}
	}
	panic("config: tanimsiz env degiskeni " + name)
}

// env bir degiskenin bash kurallarina gore cozulmus degerini dondurur.
func env(get Getenv, name string) string {
	v := lookup(name)
	val, ok := get(name)
	def := v.defValue()
	switch {
	case !ok:
		return def
	case val == "" && v.Mode == ModeEmptyDefault:
		return def
	case v.Plus && strings.HasPrefix(val, "+"):
		if def == "" {
			return val[1:]
		}
		return def + "|" + val[1:]
	}
	return val
}

// loader hata biriktiren kucuk yardimci.
type loader struct {
	get  Getenv
	errs []string
}

func (l *loader) str(name string) string { return env(l.get, name) }

func (l *loader) num(name string) int {
	s := strings.TrimSpace(l.str(name))
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		l.errs = append(l.errs, fmt.Sprintf("gecersiz sayi: %s=%q", name, s))
		return 0
	}
	return n
}

func (l *loader) num64(name string) int64 { return int64(l.num(name)) }

// flag bash'teki [ "$X" = 1 ] testi: sadece "1" acik demektir.
func (l *loader) flag(name string) bool { return strings.TrimSpace(l.str(name)) == "1" }

// LoadEnv env degiskenlerinden Config uretir (CLI alanlari bos).
func LoadEnv(get Getenv) (*Config, error) {
	l := &loader{get: get}
	c := &Config{
		Depth: l.num("DEPTH"), Conc: l.num("CONC"), KPar: l.num("KPAR"),
		DLJobs: l.num("DL_JOBS"), Rate: l.num("RATE"), UA: l.str("UA"),
		Passive: l.flag("PASSIVE"), PMaxTime: time.Duration(l.num("P_MAXTIME")) * time.Second,
		MinJSSize: l.num64("MIN_JS_SIZE"), MaxJSSize: l.num64("MAX_JS_SIZE"), KeepJS: l.flag("KEEP_JS"),
		Inline: strings.TrimSpace(l.str("INLINE")) != "0",

		VendorRE: l.str("VENDOR_RE"), VendorPathRE: l.str("VENDOR_PATH_RE"), InfraRE: l.str("INFRA_RE"),

		Gurultu: l.flag("GURULTU"), KatlaEsik: l.num("KATLA_ESIK"), KatlaOrnek: l.num("KATLA_ORNEK"),
		JSON: strings.TrimSpace(l.str("JSON")) != "0", SARIF: l.flag("SARIF"),
		Diff: strings.TrimSpace(l.str("DIFF")), IgnoreFile: strings.TrimSpace(l.str("IGNORE_FILE")),

		APIRE: l.str("API_RE"), NoiseRE: l.str("NOISE_RE"), ScopeOnly: strings.TrimSpace(l.str("SCOPE_ONLY")) == "1",
		CloudRE: l.str("CLOUD_RE"), Strict: strings.TrimSpace(l.str("STRICT")) == "1", ModuleNSRE: l.str("MODULE_NS_RE"),

		SecretRE: l.str("SECRET_RE"), SecretAssignRE: l.str("SECRET_ASSIGN_RE"),
		SecretRoots: l.str("SECRET_ROOTS"), SecretDeny: l.str("SECRET_NAME_DENY"),

		SensDocs: strings.TrimSpace(l.str("SENS_DOCS")) == "1",
		Verify:   l.flag("VERIFY"), VerifyMax: l.num("VERIFY_MAX"),

		MaxMapSize: l.num64("MAX_MAP_SIZE"), MapGuess: l.flag("MAP_GUESS"),
		MapSkipVendor: strings.TrimSpace(l.str("MAP_SKIP_VENDOR")) == "1",

		AST: strings.TrimSpace(l.str("AST")) != "0", ASTMax: l.num64("AST_MAX"),
	}
	_ = l.str("BEAUTIFY")     // Go'da anlamsiz: kabul edilir, yok sayilir
	_ = l.str("BEAUTIFY_MAX") // ayni

	if v, ok := get("IGNORE_FILE"); ok && strings.TrimSpace(v) != "" {
		c.IgnoreExplicit = true
	}
	if kt := strings.TrimSpace(l.str("KTIME")); kt != "" {
		d, err := ParseDuration(kt)
		if err != nil {
			l.errs = append(l.errs, fmt.Sprintf("gecersiz sure: KTIME=%q", kt))
		}
		c.KTime = d
	}
	if r := strings.TrimSpace(l.str("VERIFY_RATE")); r != "" {
		f, err := strconv.ParseFloat(r, 64)
		if err != nil || f < 0 {
			l.errs = append(l.errs, fmt.Sprintf("gecersiz sayi: VERIFY_RATE=%q", r))
		}
		c.VerifyRate = f
	}

	// hassas dosya gruplari + SENS_RE (gruplar SENS_DOCS'a bagli oldugu icin ozel)
	for _, g := range DefaultSensGroups {
		if g.Name == "dokuman" && !c.SensDocs {
			continue
		}
		c.SensGroups = append(c.SensGroups, g)
	}
	defSens := make([]string, len(c.SensGroups))
	for i, g := range c.SensGroups {
		defSens[i] = g.RE
	}
	def := strings.Join(defSens, "|")
	if val, ok := get("SENS_RE"); !ok {
		c.SensRE = def
	} else if strings.HasPrefix(val, "+") {
		c.SensRE = def + "|" + val[1:]
	} else {
		c.SensRE = val
	}

	if c.DLJobs < 1 {
		c.DLJobs = 1
	}
	if len(l.errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(l.errs, "; "))
	}
	return c, nil
}

// ParseDuration katana -ct bicimi: 30, 30s, 5m, 2h, 1d (birimsiz = saniye).
func ParseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	unit := time.Second
	switch s[len(s)-1] {
	case 's':
		s = s[:len(s)-1]
	case 'm':
		unit, s = time.Minute, s[:len(s)-1]
	case 'h':
		unit, s = time.Hour, s[:len(s)-1]
	case 'd':
		unit, s = 24*time.Hour, s[:len(s)-1]
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("gecersiz sure")
	}
	return time.Duration(n) * unit, nil
}

// VarNames tablodaki tum env adlari (sirali; testler icin).
func VarNames() []string {
	out := make([]string, len(Vars))
	for i, v := range Vars {
		out[i] = v.Name
	}
	sort.Strings(out)
	return out
}
