// Package model, gong'un tum paketlerince paylasilan tipleri tanimlar:
// bulgu turu (Kind), seviye (Level), kaynak (Source) ve bulgu (Finding).
package model

// Kind bir bulgunun turudur. Degerler JSON raporundaki "type" alaniyla aynidir.
type Kind string

const (
	KindEndpoint  Kind = "endpoint"
	KindWebSocket Kind = "websocket"
	KindSecret    Kind = "secret"
	KindCloud     Kind = "cloud"
	KindSensitive Kind = "sensitive_file"
	KindSourceMap Kind = "source_map"
	KindGraphQL   Kind = "graphql"
)

// KindOrder, JSON raporunda bulgularin tur sirasi.
var KindOrder = []Kind{KindSecret, KindEndpoint, KindWebSocket, KindGraphQL, KindCloud, KindSensitive}

// Level bir bulgunun seviyesidir. Degerler JSON'daki "level" alaniyla aynidir.
type Level string

const (
	LevelHigh       Level = "high"
	LevelMedium     Level = "medium"
	LevelSuspicious Level = "suspicious"
	LevelInfo       Level = "info"
)

// Rank seviyenin onemini verir: kucuk sayi = daha onemli (high=1 .. info=4).
func (l Level) Rank() int {
	switch l {
	case LevelHigh:
		return 1
	case LevelMedium:
		return 2
	case LevelSuspicious:
		return 3
	default:
		return 4
	}
}

// Turkish seviyenin metin rapordaki adidir: [yuksek] [orta] [supheli].
func (l Level) Turkish() string {
	switch l {
	case LevelHigh:
		return "yuksek"
	case LevelMedium:
		return "orta"
	case LevelSuspicious:
		return "supheli"
	default:
		return "bilgi"
	}
}

// Via bir JS iceriginin nereden geldigidir (JSON "via").
const (
	ViaKatana  = "katana"
	ViaPassive = "passive"
	ViaMap     = "map"
	ViaInline  = "inline" // HTML sayfasindaki <script> / gomulu JSON (katana'nin cektigi sayfa)
	ViaDirect  = "direct" // hedef olarak dogrudan verilen JS URL'si (gong x.com/app.js; crawl yok)
)

// MapSep, source map kaynaginin URL'sinde map URL'si ile kaynak yolunu ayirir:
// "https://h/app.js.map::src/api/client.ts".
const MapSep = "::"

// Context, AST'nin bir degere verdigi baglamdir (JSON "context").
const (
	CtxRequest = "request" // fetch / axios / xhr.open / new WebSocket ... argumani: kesin endpoint
	CtxImport  = "import"  // import / require / define argumani: modul yolu
	CtxEvent   = "event"   // .on / addEventListener / emit ... argumani: olay adi
	CtxRoute   = "route"   // rota tablosu ({path, component}) / Next.js sayfa listesi: uygulama sayfasi
)

// Source bir bulgunun geldigi JS (ya da source map kaynagi).
type Source struct {
	URL       string `json:"url"`
	Hash      string `json:"hash"`
	Via       string `json:"via"`
	MapSource string `json:"map_source,omitempty"`
}

// Finding tek bir JS dosyasindan cikan tek bir bulgudur. Rapor asamasinda ayni
// bulgunun farkli dosyalardaki kopyalari birlestirilir.
type Finding struct {
	Kind     Kind
	Category string // relative/absolute, ws, atama, aws-key, cloud, <hassas grup> ...
	Level    Level
	Value    string // secret atamasinda: `isim: "deger"`; bulutta hassas dosyada: URL
	Noise    string // "" = gercek bulgu; aksi halde gurultu kuralinin adi
	Weak     bool   // [zayif]
	Context  string // AST baglami (CtxRequest ...); bos = bilinmiyor
}

// IsNoise bulgunun gurultu etiketi tasiyip tasimadigini verir.
func (f Finding) IsNoise() bool { return f.Noise != "" }
