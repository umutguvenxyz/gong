// Package secret JS icindeki secret / token adaylarini bulur ve seviyelendirir.
//
//	[yuksek]  bilinen format: AWS, Azure, Google, GitHub/GitLab, Slack, Stripe, OpenAI/Anthropic,
//	          SendGrid, Twilio, npm, baglanti dizesi (user:pass@), JWT, PEM/PGP ... (config.DefaultSecretRE)
//	[orta]    secret adi + GUCLU deger      clientSecret: "Qw7Er9Ty2Ui4Op6As8Df"
//	[supheli] secret adi + ZAYIF deger      password: "Deneme54"
//	          ya da siradan ad + GUCLU deger foo: "Zk3k9Lm2Pq8Rt5Vw1Xy4aaQ"
//	(siradan ad + zayif deger gosterilmez)
//
// Isim listesi YOK: her tirnakli atama adaydir; isim camelCase / - / _ / . ile parcalanip
// SECRET_ROOTS / SECRET_NAME_DENY ile degerlendirilir. Tarama HER ZAMAN ham dosyada yapilir.
package secret

import (
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/umutguvenxyz/gong/internal/model"
	"github.com/umutguvenxyz/gong/internal/noise"
)

// Checker secret tarayicisi (goroutine-safe; durum tutmaz).
type Checker struct {
	strict     bool
	roots      map[string]bool
	deny       map[string]bool
	known      *model.Grep    // SECRET_RE (grep -o, leftmost-longest; dallara bolunmus hizli motor)
	knownMatch *regexp.Regexp // SECRET_RE (degerin icinde gecme testi)
	assign     *regexp.Regexp // SECRET_ASSIGN_RE (grep -oi)
}

// New SECRET_RE, SECRET_ASSIGN_RE, SECRET_ROOTS, SECRET_NAME_DENY ile tarayici olusturur.
func New(secretRE, assignRE, roots, deny string, strict bool) (*Checker, error) {
	c := &Checker{strict: strict, roots: wordSet(roots), deny: wordSet(deny)}
	var err error
	if secretRE != "" {
		if c.known, err = model.NewGrep(secretRE, false); err != nil {
			return nil, err
		}
		c.knownMatch = regexp.MustCompile(secretRE)
	}
	if assignRE != "" {
		if c.assign, err = model.CompileGrep(assignRE, true); err != nil {
			return nil, err
		}
	}
	return c, nil
}

var wordSplit = regexp.MustCompile(`[|, ]+`)

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range wordSplit.Split(s, -1) {
		if w != "" {
			m[model.LowerASCII(w)] = true
		}
	}
	return m
}

// pemBody: baslik + >= 64 karakter base64 govde (kacisli \n, bosluk, tirnak, + , ile ayrilmis
// template / string birlestirmesi dahil). Satir sonlari atilmis metinde aranir.
var pemBody = regexp.MustCompile("-----BEGIN [A-Z ]*PRIVATE KEY-----(\\\\+[rn]|[[:space:]]|[\"'`+,])*[A-Za-z0-9+/=]{64}")

// knownTypes sirayla denenir: ilk eslesen tur adi. Onek (^) ya da icerik testi.
var knownTypes = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`^(AKIA|ASIA)`), "aws-key"},
	{regexp.MustCompile(`^(AIza|ya29\.|GOCSPX-)`), "google"},
	{regexp.MustCompile(`^AAAA[\w-]{7}:`), "firebase-fcm"},
	{regexp.MustCompile(`^(gh[pousr]_|github_pat_)`), "github"},
	{regexp.MustCompile(`^glpat-`), "gitlab"},
	{regexp.MustCompile(`^https://hooks\.slack\.com/`), "slack-webhook"},
	{regexp.MustCompile(`^xox|^xapp-`), "slack"},
	{regexp.MustCompile(`^https://discord`), "discord-webhook"},
	{regexp.MustCompile(`^[spr]k_live_`), "stripe"},
	{regexp.MustCompile(`^(AccountKey=|SharedAccessKey=)|8Q~`), "azure"},
	{regexp.MustCompile(`^(sk-ant-|sk-proj-|sk-)`), "ai-api"},
	{regexp.MustCompile(`^hf_`), "huggingface"},
	{regexp.MustCompile(`^SG\.`), "sendgrid"},
	{regexp.MustCompile(`^SK[0-9a-f]{32}$`), "twilio"},
	{regexp.MustCompile(`^key-`), "mailgun"},
	{regexp.MustCompile(`-us[0-9]{1,2}$`), "mailchimp"},
	{regexp.MustCompile(`^shp(at|ca|pa|ss)_`), "shopify"},
	{regexp.MustCompile(`^sq0`), "square"},
	{regexp.MustCompile(`^(npm_|pypi-|dckr_pat_)`), "paket-token"},
	{regexp.MustCompile(`^(dop_v1_|hvs\.|lin_api_|PMAK-|ATATT3|glc_)`), "servis-token"},
	{regexp.MustCompile(`^[0-9]{8,10}:AA`), "telegram-bot"},
	{regexp.MustCompile(`^(mongodb|postgres|mysql|redis|amqp)[a-z+]*://`), "baglanti-dizesi"},
	{regexp.MustCompile(`^sk\.eyJ`), "mapbox"},
	{regexp.MustCompile(`^eyJ`), "jwt"},
	{regexp.MustCompile(`PRIVATE KEY`), "private-key"},
}

// KnownType bilinen formatli anahtarin turu.
func KnownType(k string) string {
	for _, t := range knownTypes {
		if t.re.MatchString(k) {
			return t.name
		}
	}
	return "secret"
}

// Scan ham dosya icerigindeki secret bulgularini dondurur. Sira: bilinen formatlar,
// Basic auth, base64 icinden cozulenler, sonra atamalar ilk gorulme sirasiyla.
func (c *Checker) Scan(raw []byte) []model.Finding {
	return c.scan(raw, true)
}

func (c *Checker) scan(raw []byte, decode bool) []model.Finding {
	var out []model.Finding
	known := c.knownKeys(raw)

	// PEM: sadece baslik ("-----BEGIN RSA PRIVATE KEY-----" kutuphane sabiti) -> [yuksek]
	// DEGIL, "pem-baslik" gurultusu. Gercek anahtar: baslik + >= 64 karakter govde.
	if hasPEM(known) && !pemBody.Match(stripCRLF(raw)) {
		var heads, rest []string
		for _, k := range known {
			if strings.Contains(k, "PRIVATE KEY") {
				heads = append(heads, k)
			} else {
				rest = append(rest, k)
			}
		}
		sort.Strings(heads)
		for _, k := range heads {
			out = append(out, model.Finding{Kind: model.KindSecret, Category: "private-key", Level: model.LevelHigh, Value: k, Noise: "pem-baslik"})
		}
		known = rest
	}
	K := make(map[string]bool, len(known))
	for _, k := range known {
		K[k] = true
		out = append(out, model.Finding{Kind: model.KindSecret, Category: KnownType(k), Level: model.LevelHigh, Value: k})
	}
	if decode {
		out = append(out, c.decoded(raw, K)...)
	}
	if c.assign == nil {
		return out
	}
	return append(out, c.assignments(raw, known, K)...)
}

// ScanStrings disaridan verilen degerlerde (AST'nin birlestirdigi "AK"+"IA.." gibi parcali
// string'ler) sadece bilinen formatlari arar.
func (c *Checker) ScanStrings(strs []string) []model.Finding {
	var out []model.Finding
	for _, s := range strs {
		for _, k := range c.knownKeys([]byte(s)) {
			if strings.Contains(k, "PRIVATE KEY") {
				continue // tek basina baslik: Scan'deki govde kontrolu burada yapilamaz
			}
			out = append(out, model.Finding{Kind: model.KindSecret, Category: KnownType(k), Level: model.LevelHigh, Value: k})
		}
	}
	return out
}

func (c *Checker) knownKeys(raw []byte) []string {
	if c.known == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	c.known.Each(raw, func(m []byte) {
		if k := string(m); !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	})
	return out
}

func hasPEM(keys []string) bool {
	for _, k := range keys {
		if strings.Contains(k, "PRIVATE KEY") {
			return true
		}
	}
	return false
}

func stripCRLF(b []byte) []byte {
	return []byte(strings.NewReplacer("\r", "", "\n", "").Replace(string(b)))
}

type assignEntry struct {
	f     model.Finding
	level int // 2 = orta, 3 = supheli
	w     string
}

var (
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9_$.-]+`)
	bearerRe = regexp.MustCompile(`^(?i:bearer|basic|token)[ \t]+`)
	numName  = regexp.MustCompile(`^[0-9]`)
	hexName  = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
)

// assignments SECRET_ASSIGN_RE adaylarini seviyelendirir. Ayni deger dosyada tek satir:
// gurultu olmayan once, sonra en yuksek seviye.
func (c *Checker) assignments(raw []byte, known []string, K map[string]bool) []model.Finding {
	var list []*assignEntry
	best := map[string]*assignEntry{}
	rawSeen := map[string]bool{}
	model.GrepO(c.assign, raw, func(mb []byte) {
		m := string(mb)
		q := m[len(m)-1]
		if q != '"' && q != '\'' && q != '`' { // tirnaksiz (ozel SECRET_ASSIGN_RE)
			if !rawSeen[m] {
				rawSeen[m] = true
				list = append(list, &assignEntry{f: model.Finding{Kind: model.KindSecret, Category: "atama", Level: model.LevelSuspicious, Value: m}})
			}
			return
		}
		b := strings.TrimSuffix(m[:len(m)-1], `\`)
		v := b[strings.LastIndexAny(b, "\"'`")+1:]
		w := v
		if bearerRe.MatchString(w) {
			w = w[strings.IndexAny(w, " \t"):]
			w = strings.TrimLeft(w, " \t")
		}
		if w == "" || K[w] {
			return
		}
		for _, k := range known {
			if strings.Contains(w, k) { // bilinen format zaten [yuksek]
				return
			}
		}
		if c.knownMatch != nil && c.knownMatch.MatchString(w) {
			return
		}
		if c.strict && noise.HardReject(w) != "" {
			return
		}
		nm := nameRe.FindString(m)
		if strings.Contains(nm, "--") { // "-----BEGIN PUBLIC KEY-----" parcasi isim degil
			nm = ""
		}
		if len(nm) > 80 {
			nm = nm[len(nm)-80:]
		}
		s := Strong(w)
		r := nm != "" && c.nameRoot(nm)
		// rakamla baslayan ya da >= 16 hex isim = tablo / dizi anahtari (chunk hash tablosu)
		if c.strict && !r && (numName.MatchString(nm) || (len(nm) >= 16 && hexName.MatchString(nm))) {
			s = false
		}
		// kok yoksa ve deger kod tanimlayicisina benziyorsa ya da isimle 4 harflik ortak onek
		// tasiyorsa (sirali ad listesi komsulari) gosterme
		if c.strict && !r && s && (noise.CamelID(w) || (len(nm) >= 4 && prefix4(w) == prefix4(nm))) {
			s = false
		}
		lv := 0
		switch {
		case r && s:
			lv = 2
		case r || s:
			lv = 3
		}
		if lv == 0 {
			return
		}
		nz := ""
		if c.strict {
			nz = noise.SecretLabel(&noise.SecretCand{Name: nm, Value: w, Root: r, Strong: s})
		}
		val := m
		if nm != "" {
			val = nm + `: "` + v + `"`
		}
		cat := "atama"
		if svc := ServiceOf(nm); svc != "" {
			cat = svc
		}
		f := model.Finding{Kind: model.KindSecret, Category: cat, Level: levelOf(lv), Value: val, Noise: nz}
		if e, ok := best[w]; ok {
			if (e.f.Noise != "" && nz == "") || ((e.f.Noise != "") == (nz != "") && lv < e.level) {
				e.f, e.level = f, lv
			}
			return
		}
		e := &assignEntry{f: f, level: lv, w: w}
		best[w] = e
		list = append(list, e)
	})
	out := make([]model.Finding, len(list))
	for i, e := range list {
		out[i] = e.f
	}
	return out
}

func prefix4(s string) string {
	if len(s) > 4 {
		return s[:4]
	}
	return s
}

func levelOf(lv int) model.Level {
	if lv == 2 {
		return model.LevelMedium
	}
	return model.LevelSuspicious
}

// NameParts ismi parcalar: camelCase, rakam, - _ . $ sinirlari; kucuk harf.
// "clientSecret" -> client secret; "x-api-key2" -> x api key 2; "XMLHttpRequest" -> xml http request
func NameParts(s string) []string {
	var parts []string
	cur := []byte{}
	isAlpha := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
	isDig := func(c byte) bool { return c >= '0' && c <= '9' }
	isUp := func(c byte) bool { return c >= 'A' && c <= 'Z' }
	isLo := func(c byte) bool { return c >= 'a' && c <= 'z' }
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlpha(c) && !isDig(c) {
			if len(cur) > 0 {
				parts = append(parts, model.LowerASCII(string(cur)))
			}
			cur = cur[:0]
			continue
		}
		if len(cur) > 0 {
			p := s[i-1]
			var nx byte
			if i+1 < len(s) {
				nx = s[i+1]
			}
			if (isUp(c) && (isLo(p) || isDig(p) || (isUp(p) && isLo(nx)))) || (isDig(c) && isAlpha(p)) || (isAlpha(c) && isDig(p)) {
				parts = append(parts, model.LowerASCII(string(cur)))
				cur = cur[:0]
			}
		}
		cur = append(cur, c)
	}
	if len(cur) > 0 {
		parts = append(parts, model.LowerASCII(string(cur)))
	}
	return parts
}

// nameRoot isim bir secret adi mi: bir parca (ya da yan yana iki parcanin birlesimi:
// api+key) SECRET_ROOTS'ta ve hicbir parca / ikili SECRET_NAME_DENY'de degil.
func (c *Checker) nameRoot(nm string) bool {
	P := NameParts(nm)
	r := false
	for i := range P {
		pair := ""
		if i+1 < len(P) {
			pair = P[i] + P[i+1]
		}
		if c.deny[P[i]] || (pair != "" && c.deny[pair]) {
			return false
		}
		if c.roots[P[i]] || (pair != "" && c.roots[pair]) {
			r = true
		}
	}
	return r
}

var (
	uuidRe   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	hexRe    = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	b64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]+=?=?$`)
	b64urlRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Strong GUCLU deger: >= 16 karakter + entropi >= 3.5 + >= 2 karakter sinifi, ya da ham sekil:
// 32/40/64 hex, >= 32 base64/base64url. UUID (8-4-4-4-12) guclu SAYILMAZ (cogu id).
func Strong(w string) bool {
	if uuidRe.MatchString(w) {
		return false
	}
	l := len(w)
	if hexRe.MatchString(w) && (l == 32 || l == 40 || l == 64) {
		return true
	}
	if l >= 32 && (b64Re.MatchString(w) || b64urlRe.MatchString(w)) {
		return true
	}
	return l >= 16 && classes(w) >= 2 && Entropy(w) >= 3.5
}

func classes(w string) int {
	var lo, up, di, ot int
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case c >= 'a' && c <= 'z':
			lo = 1
		case c >= 'A' && c <= 'Z':
			up = 1
		case c >= '0' && c <= '9':
			di = 1
		default:
			ot = 1
		}
	}
	return lo + up + di + ot
}

// Entropy bayt bazli Shannon entropisi (bit).
func Entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var cnt [256]int
	for i := 0; i < len(s); i++ {
		cnt[s[i]]++
	}
	e, n := 0.0, float64(len(s))
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	return e
}
