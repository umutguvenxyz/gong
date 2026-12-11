package config

import "strings"

// Varsayilan listeler okunabilir Go dilimleri olarak tutulur; calisma aninda "|" ile
// birlestirilip regex olur. Her listenin NEDEN var oldugu bash surumundeki yorumlarla
// aynidir; degistirirken o gerekceleri koru.

func alt(parts ...string) string { return strings.Join(parts, "|") }

// DefaultVendorRE: dosya ADINA (kucuk harf, query'siz) uyar. Her sitede ayni dagitilan
// kutuphaneler indirilmez. Uygulama kodu olabilecek genel adlar (app, main, user.js,
// pdf.js, dojo.js ...) bilerek YOK; kisa / genel adlar tam dosya adina CAPALI.
var DefaultVendorRE = alt(
	`jquery`, `bootstrap`, `gtag`, `gtm\.js`, `analytics`, `polyfill`, `react`, `vue\.min`, `angular`,
	`modernizr`, `lodash`, `moment`, `hotjar`, `recaptcha`, `fbevents`, `datatables`, `kendo`, `tinymce`,
	`ckeditor`, `codemirror`, `xlsx`, `filesaver`, `jstree`, `select2`, `swiper`, `slick`, `owl\.carousel`,
	`chart(\.min|js)`, `highcharts`, `fullcalendar`, `pdfmake`, `mathjax`, `popper`, `tippy`, `flatpickr`,
	`dropzone`, `font-?awesome`, `three\.min`, `d3\.min`, `sweetalert`, `toastr`, `moment-timezone`,
	// tam dosya adina capali kutuphaneler
	`^pdf\.worker(\.min)?\.[mc]?js$`, `^ext-all[a-z-]*(\.min)?\.[mc]?js$`, `^chart(\.bundle|\.umd)?(\.min)?\.[mc]?js$`,
	`^(mustache|tether|require|requirejs|prism|jwplayer)(\.min)?\.[mc]?js$`, `^videojs[a-z0-9.-]*\.[mc]?js$`,
	`^video\.min\.[mc]?js$`, `\.pkgd(\.min)?\.[mc]?js$`, `^vendors?(\.min)?\.[mc]?js$`,
	// buyuk kutuphaneler: harita, grafik, medya, editor, kripto, tema
	`^ort([.-][a-z0-9]+)*\.[mc]?js$`, `onnxruntime`, `tensorflow`, `^tfjs`, `^ogv[a-z0-9-]*\.[mc]?js$`,
	`emoji-mart`, `emojibase`, `twemoji`, `html2canvas`, `jspdf`, `pdf-lib`, `exceljs`, `papaparse`,
	`^quill(\.min)?\.js$`, `summernote`, `froala`, `^ace\.js$`, `monaco`, `^leaflet(-src)?(\.min)?\.js$`,
	`^ol(\.min)?\.js$`, `openlayers`, `^cesium(\.min)?\.js$`, `mapbox-gl`, `maplibre`, `echarts`, `apexcharts`,
	`plotly`, `amcharts`, `^plyr(\.min)?\.js$`, `^hls(\.min)?\.js$`, `dash\.all`, `mediaelement`, `lottie`,
	`bodymovin`, `^gsap(\.min)?\.js$`, `tweenmax`, `^anime(\.min)?\.js$`, `^aos(\.min)?\.js$`, `^wow(\.min)?\.js$`,
	`lightbox`, `fancybox`, `magnific-popup`, `photoswipe`, `glightbox`, `^isotope`, `^masonry`, `^packery`,
	`^sortable(\.min)?\.js$`, `dragula`, `^cropper(\.min)?\.js$`, `intl-tel-input`, `libphonenumber`, `zxcvbn`,
	`crypto-js`, `^forge(\.min)?\.js$`, `jsencrypt`, `^elliptic(\.min)?\.js$`, `socket\.io(\.min)?\.js$`,
	`^signalr(\.min)?\.js$`, `^sockjs(\.min)?\.js$`, `^stomp(\.min)?\.js$`, `^i18next(\.min)?\.js$`,
	`^axios(\.min)?\.js$`, `adminlte`, `^materialize(\.min)?\.js$`, `^uikit(\.min)?\.js$`, `^foundation(\.min)?\.js$`,
	`^semantic(\.min)?\.js$`,
)

// DefaultVendorPathRE: URL YOLUNA (kucuk harf, query'siz) uyar. WordPress cekirdegi ve her
// sitede ayni olan populer eklentiler; tema klasorleri, cache paketleri, ozel eklentiler ATLANMAZ.
var DefaultVendorPathRE = alt(
	`/wp-includes/js/`,
	`/wp-content/plugins/(`+alt(`elementor`, `elementor-pro`, `contact-form-7`, `wp-rocket`, `wordpress-seo`,
		`woocommerce`, `jetpack`, `litespeed-cache`, `wpforms-lite`, `revslider`, `js_composer`, `ninja-forms`,
		`gravityforms`, `forminator`, `wp-smushit`, `w3-total-cache`, `google-site-kit`, `complianz-gdpr`,
		`cookie-law-info`, `really-simple-ssl`, `loco-translate`, `akismet`, `updraftplus`, `wordfence`,
		`all-in-one-seo-pack`, `duplicate-post`, `tablepress`)+`)/`,
	`/node_modules/`, `/bower_components/`,
)

// DefaultInfraRE: altyapi / CDN / bot-koruma JS'leri (hedefin kodu degil; cogu obfuscated).
// URL yoluna uyar: Cloudflare, Imperva, Akamai, F5/Shape, SiteGround, Vercel olcum,
// Dynatrace, WP Rocket beacon, WP emoji, Kasada.
var DefaultInfraRE = alt(
	`/cdn-cgi/`, `/_incapsula_resource`, `/akam/[0-9]+/`, `/_sec/(cp_challenge|sbsd)`, `/tspd/`, `/tsbd/`,
	`/\.well-known/sgcaptcha`, `/_vercel/(insights|speed-insights)/`, `/ruxitagentjs_`,
	`/wpr-beacon(\.min)?\.js$`, `/wp-emoji-release(\.min)?\.js$`,
	`/[0-9a-f]+-[0-9a-f]+-[0-9a-f]+-[0-9a-f]+-[0-9a-f]+/[0-9a-f]+-[0-9a-f]+-[0-9a-f]+-[0-9a-f]+-[0-9a-f]+/(ips|p)\.js$`,
)

// ComboRE: Moodle birlestirici yukleyicileri dosya adi ne olursa olsun TUM AMD paketini
// dondurur (uygulama kodu dahil) -> vendor filtresi bunlara uygulanmaz.
const ComboRE = `/(requirejs|javascript|yui_combo)\.php/`

// HostRE: 3rd-party CDN / tracker hostlari (zaten scope disi).
const HostRE = `^https?://([^/]*\.)?(googletagmanager|google-analytics|doubleclick|googlesyndication|gstatic|facebook\.net|hotjar|clarity\.ms|cdnjs\.cloudflare|jsdelivr|unpkg|cloudflareinsights)\.`

// --- endpoint aday regex'i: "genis yakala + agresif filtrele" (LinkFinder tarzi) ---
const (
	jq = "[\"'`]"                       // acilis/kapanis: " ' `
	jc = `[A-Za-z0-9_~.%/?=&+:@!$#{}-]` // string icinde izinli karakter (bosluk , ; ( ) yok)
	jr = `[A-Za-z0-9_${}-]`             // goreli yolun ilk karakteri (${ template dahil)
)

// OldAPIRE: tirnaksiz da yakalanan eski api isaretli yollar.
const OldAPIRE = `/api(/[A-Za-z0-9._~%?=&+-]+)+|/graphql[A-Za-z0-9._~%/?=&+-]*|/rest/[A-Za-z0-9._~%?=&+-]+|/v[0-9]+/[A-Za-z0-9._~%?=&+-]+|/[A-Za-z0-9._~%/-]+\.(json|php|aspx?|ashx|asmx|axd|svc|jsp|do|action|cgi)([?][A-Za-z0-9._~%=&+-]*)?`

// DefaultAPIRE: tirnak/backtick icindeki tum yol-benzeri stringler + OldAPIRE.
var DefaultAPIRE = jq + `((https?|wss?)://` + jc + `{3,250}|/` + jc + `{1,250}|\.\.?/` + jc + `{1,250}|` +
	jr + `[A-Za-z0-9_.${}-]*/` + jc + `{1,250}|[A-Za-z0-9_-]+\.(json|php|aspx?|ashx|asmx|axd|svc|jsp|do|action|cgi)([?]` +
	jc + `{0,200})?)` + jq + `|` + OldAPIRE

// DefaultNoiseRE: endpoint adayi buna uyarsa atilir (3rd-party, statik dosya, MIME, tarih
// formati, modul yolu ...). Korunan degerler (sunucu uzantili / sicak segmentli) buna girmez.
var DefaultNoiseRE = alt(
	`googletagmanager`, `google-analytics`, `doubleclick`, `googlesyndication`, `gstatic`, `facebook\.(net|com)`,
	`hotjar`, `clarity\.ms`, `cdnjs`, `jsdelivr`, `unpkg`, `cloudflareinsights`, `w3\.org`, `schema\.org`,
	`example\.(com|org|net)`, `sizzlejs`, `jquery`, `mozilla\.org`, `git(hub|lab)\.com`, `npmjs`, `purl\.org`,
	`xmlns`, `ns\.adobe\.com`, `fonts\.googleapis`, `youtube\.com`, `youtu\.be`, `twitter\.com`, `linkedin\.com`,
	`instagram\.com`, `reactjs\.org`, `react\.dev`, `vuejs\.org`, `angular\.io`, `stackoverflow\.com`,
	`wikipedia\.org`, `creativecommons\.org`, `apache\.org`, `opensource\.org`, `getbootstrap`, `fontawesome`,
	`sentry\.io`, `momentjs`, `lodash\.com`, `polyfill\.io`, `node_modules`, `webpack`,
	`\.(png|jpe?g|gif|svg|css|s[ac]ss|less|woff2?|ttf|eot|otf|ico|map|[mc]?jsx?|tsx?|vue|webp|avif|bmp|mp[34]|webm|ogg|wav|glb|gltf)([?#]|$)`,
	`^(text|application|image|audio|video|font|multipart|model|message)/(x-[a-z0-9.+-]+|vnd\.[a-z0-9.+-]+|[a-z0-9-]+[.+][a-z0-9.+-]+|json|xml|html|xhtml|plain|css|csv|javascript|ecmascript|vbscript|xsl|xslt|pdf|zip|gzip|octet-stream|png|jpe?g|pjpeg|gif|webp|svg|bmp|tiff?|avif|heic|heif|ico|mp4|mpeg|ogg|webm|wav|mp3|aac|flac|opus|calendar|markdown|rtf|msword|woff2?|ttf|otf|sfnt|form-data|mixed|alternative|related|rfc822|wasm|richtext|tab-separated-values|vtt|event-stream|quicktime|3gpp2?|gltf-binary|template|babel|typescript|jsx|plain-text)$`,
	`^(d{1,4}|m{1,4}|y{2,4}|h{1,2})[/.-]`, `^[0-9./:+-]+$`, `^/+$`, `^\.\.?/$`, `^.{1,2}$`, `^[a-z]/[a-z]+$`,
	`^[a-z]+/[a-z]$`, `^(and|for)/(or|in)$`, `^https?/[0-9.]+$`, `^sha-?[0-9]+/[0-9]+$`, `githubusercontent\.com`,
	`webkit\.org`, `chromium\.org`, `crbug\.com`, `bugzilla\.`,
	`^(core-js|babel-runtime|regenerator-runtime|react-dom|rxjs|tslib|readable-stream)/`,
)

// DefaultModuleNSRE: STRICT=1'de modul sayilan kutuphane ad alanlari (goreli degerin ilk
// parca(lar)i). Sadece kutuphane adlari; api, user, admin, app gibi genel kelimeler YOK.
var DefaultModuleNSRE = alt(
	// AMD / RequireJS / Dojo / metafizzy
	`esri`, `dnd-core`, `react-dnd(-[a-z0-9-]+)?`, `tap-listener`, `unidragger`, `dojo`, `dijit`, `dojox`, `dgrid`,
	`dstore`, `xstyle`, `put-selector`, `requirejs`, `require-css`, `durandal`, `pdfjs-dist`, `isotope(-layout)?`,
	`outlayer`, `masonry(-layout)?`, `packery`, `flickity`, `fizzy-ui-utils`, `desandro-[a-z-]+`, `ev-emitter`,
	`eventie`, `eventEmitter`, `get-size`, `get-style-property`, `matches-selector`, `doc-ready`, `imagesloaded`,
	// Magento 2, SAP UI5 (sap/opu, sap/bc gibi gercek ICF/OData yollari HARIC), Ext JS, Liferay
	`mage`, `Magento_[A-Za-z0-9]+`, `knockoutjs`, `varien`, `fotorama`,
	`sap/(m|f|ui|ushell|fe|tnt|uxap|suite|viz|makit|me|ndc|ovp|collaboration|chart|gantt|landvisz|rules|zen|apf|uiext|esh|insight|cux|feedback|webanalytics|base|cards|fileviewer)`,
	`Ext/(app|data|form|grid|tree|window|panel|button|layout|util|view|toolbar|tab|menu|chart|field|picker|container|dom|draw|event|fx|list|selection|slider|state|tip|ux)`,
	`ext/(packages|classic|modern|src|build)`, `frontend-js-[a-z0-9-]+`, `frontend-taglib[a-z0-9-]*`,
	`liferay-[a-z0-9-]+`, `metal-[a-z0-9-]+`, `clay-[a-z0-9-]+`,
	// React / Next / Vue / Nuxt / Svelte / Angular / Ember / Backbone / Knockout / Polymer / Lit
	`react`, `react-dom`, `react-[a-z0-9-]+`, `preact`, `prop-types`,
	`next/(router|link|head|image|script|dynamic|navigation|font|dist|server|app|document|config|amp|error|legacy|compat|og|headers|cache|types|constants)`,
	`vue`, `vue-[a-z0-9-]+`, `vuex`, `pinia`, `nuxt`, `vuetify`, `quasar`, `element-ui`, `element-plus`,
	`ant-design-vue`, `bootstrap-vue`, `svelte`, `angular`, `angular-[a-z0-9-]+`, `ngx-[a-z0-9-]+`, `ng2-[a-z0-9-]+`,
	`primeng`, `ember`, `ember-[a-z0-9-]+`, `backbone`, `backbone\.[a-z]+`, `marionette`, `underscore`, `knockout`,
	`knockout-[a-z0-9-]+`, `polymer`, `iron-[a-z0-9-]+`, `paper-[a-z0-9-]+`, `neon-[a-z0-9-]+`, `lit-html`, `lit-element`,
	// yardimci / polyfill / tarih-dil / ikon / editor / grafik / harita
	`core-js`, `regenerator-runtime`, `tslib`, `lodash`, `lodash-es`, `lodash\.[a-z]+`, `ramda`, `immer`, `axios`,
	`classnames`, `whatwg-fetch`, `es6-promise`, `es6-collections`, `object-assign`, `query-string`, `path-to-regexp`,
	`moment`, `moment-timezone`, `dayjs`, `date-fns`, `luxon`, `numeral`, `flatpickr`, `select2`, `i18next(-[a-z0-9-]+)?`,
	`intl-[a-z0-9-]+`, `cldr`, `cldr-data`, `globalize`, `fa/(solid|regular|brands|light|duotone|thin|sharp)`,
	`fa-(solid|regular|brands|light|duotone|thin|sharp)`, `mdi`, `material-icons`, `material-symbols`,
	`material-design-icons`, `bootstrap-icons`, `heroicons`, `feather-icons`, `ionicons`, `lucide`, `lucide-[a-z]+`,
	`octicons`, `simple-icons`, `tabler-icons`, `remixicon`, `boxicons`, `line-awesome`, `flag-icons?`, `codemirror`,
	`ace/(mode|theme|ext|keybinding|snippets|worker|lib)`, `vs/(editor|base|platform|language|basic-languages)`,
	`monaco-editor`, `tinymce`, `ckeditor5?`, `highlight\.js`, `prismjs`, `echarts`, `zrender`, `chart\.js`, `d3`,
	`d3-[a-z-]+`, `leaflet`, `ol`, `mapbox-gl`, `three/(src|examples|addons|build)`, `jszip`, `quill`, `summernote`,
	`sortablejs`, `swiper`, `bootstrap`, `tippy\.js`, `datatables\.net(-[a-z0-9-]+)?`, `handlebars`, `mustache`,
	`dompurify`, `marked`, `katex`, `mathjax`,
	`firebase/(app|analytics|firestore|database|storage|messaging|functions|performance|remote-config|app-check|installations|compat)`,
	`workbox-[a-z-]+`, `yui`, `kendo`, `zone\.js`, `es-errors`, `es-object-atoms`, `es-define-property`,
	`es-set-tostringtag`, `es-abstract`, `es-shim-unscopables`, `es-to-primitive`, `call-bind`, `call-bind-apply-helpers`,
	`call-bound`, `math-intrinsics`, `has-symbols`, `has-tostringtag`, `has-proto`, `dunder-proto`, `get-intrinsic`,
	`get-proto`, `gopd`, `hasown`, `side-channel(-[a-z]+)?`, `function-bind`, `define-data-property`,
	`set-function-length`, `object-inspect`,
)

// DefaultCloudRE: scope disi olsa da TUTULAN bulut / PaaS hostlari (host'un SONUNA uyar).
var DefaultCloudRE = `(^|\.)(` + alt(
	`firebaseio\.com`, `firebasedatabase\.app`, `firebaseapp\.com`, `firebasestorage\.app`,
	`firebasestorage\.googleapis\.com`, `web\.app`, `appspot\.com`, `amazonaws\.com`, `cloudfront\.net`,
	`awsapps\.com`, `amplifyapp\.com`, `on\.aws`, `storage\.googleapis\.com`, `run\.app`, `cloudfunctions\.net`,
	`blob\.core\.windows\.net`, `file\.core\.windows\.net`, `azurewebsites\.net`, `azurestaticapps\.net`,
	`azure-api\.net`, `azureedge\.net`, `azurefd\.net`, `cloudapp\.azure\.com`, `database\.windows\.net`,
	`digitaloceanspaces\.com`, `ondigitalocean\.app`, `herokuapp\.com`, `onrender\.com`, `fly\.dev`, `supabase\.co`,
	`vercel\.app`, `netlify\.app`, `pages\.dev`, `workers\.dev`, `r2\.dev`, `r2\.cloudflarestorage\.com`,
	`backblazeb2\.com`, `wasabisys\.com`, `oraclecloud\.com`, `aliyuncs\.com`, `myqcloud\.com`, `algolia\.net`,
	`algolianet\.com`, `mongodb\.net`, `elastic-cloud\.com`, `cloud\.es\.io`, `ngrok\.io`, `ngrok-free\.app`,
) + `)$`

// SensGroup hassas dosya referansi grubu. Regex kucuk harfli YOLA uygulanir (yol her zaman
// "/" ile baslar). Sira onemli: ilk uyan grup kazanir (.env.bak -> env, index.php.bak -> yedek).
type SensGroup struct{ Name, RE string }

// DefaultSensGroups varsayilan hassas dosya gruplari (rapordaki sira DIFFERENT: bkz. report).
var DefaultSensGroups = []SensGroup{
	{"env", `/\.env(\.[a-z0-9_-]+)*$|[a-z0-9_-]\.env$`},
	{"repo", `/\.(git|svn|hg)(/|$)|/(\.ds_store|\.gitlab-ci\.ya?ml|docker-compose[a-z0-9._-]*\.ya?ml|dockerfile)$`},
	{"anahtar", `\.(pem|key|p12|pfx|jks|keystore|ppk|crt|cer)$|/(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\.pub)?$|/\.htpasswd$`},
	{"yedek", `\.(bak|old|orig|backup|save|swp|tmp)$|\.[a-z0-9]+~$`},
	{"db", `\.(sql|db|sqlite|sqlite3|mdb|accdb|dump|bson)(\.(gz|zip|bz2|xz|7z))?$`},
	{"log", `\.log(\.[0-9]+)?(\.gz)?$`},
	{"arsiv", `\.(zip|tar|tgz|gz|7z|rar|bz2|xz|war|jar)$`},
	{"config", `\.(ya?ml|toml|ini|conf|cfg|config|properties)$|/appsettings[a-z0-9._-]*\.json$|/wp-config\.php`},
	{"meta", `/(package\.json|package-lock\.json|composer\.json|composer\.lock|yarn\.lock|gemfile(\.lock)?|requirements\.txt)$`},
	{"dokuman", `\.(xlsx|xls|csv|docx|doc|pdf|odt|ods)$`},
}

// SensReportOrder, rapor bolum 4'teki grup sirasi.
var SensReportOrder = []string{"env", "db", "arsiv", "yedek", "anahtar", "log", "repo", "config", "meta", "dokuman", "dokuman-ad", "diger"}

// SensCandRE: tirnakli, bosluk / virgul / tirnak / ters bolu icermeyen aday (JSON'daki \" kapanisi dahil).
const SensCandRE = jq + "[^\"'`[:space:],\\\\]+\\\\?" + jq

// DefaultSecretRE: bilinen formatli anahtarlar -> [yuksek]. Hepsi ayirt edici onek tasir
// (yanlis pozitif dusuk). Tur adi icin secret.KnownType'a bak.
var DefaultSecretRE = alt(
	// AWS / Google / GitHub / GitLab / Slack / Stripe
	`AKIA[0-9A-Z]{16}`, `ASIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_-]{35}`, `gh[pousr]_[0-9A-Za-z]{36}`,
	`github_pat_[0-9A-Za-z_]{82}`, `glpat-[0-9A-Za-z_-]{20}`,
	`xox[baprs]-[0-9A-Za-z-]{10,48}`, `xapp-[0-9]-[A-Z0-9]+-[0-9]+-[0-9a-f]{64}`,
	`https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[0-9A-Za-z]{20,}`,
	`https://discord(app)?\.com/api/webhooks/[0-9]{15,}/[0-9A-Za-z_-]{40,}`,
	`sk_live_[0-9A-Za-z]{16,}`, `pk_live_[0-9A-Za-z]{16,}`, `rk_live_[0-9A-Za-z]{16,}`,
	// Azure
	`AccountKey=[A-Za-z0-9+/]{86}==`, `SharedAccessKey=[A-Za-z0-9+/]{43}=`,
	`[A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{34}`,
	// Google OAuth / FCM
	`ya29\.[0-9A-Za-z_-]{20,}`, `GOCSPX-[0-9A-Za-z_-]{28}`, `AAAA[0-9A-Za-z_-]{7}:[0-9A-Za-z_-]{140}`,
	// yapay zeka
	`sk-ant-[0-9A-Za-z_-]{32,}`, `sk-proj-[0-9A-Za-z_-]{40,}`, `sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}`,
	`hf_[A-Za-z]{34}`,
	// e-posta / SMS / odeme
	`SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}`, `SK[0-9a-f]{32}`, `key-[0-9a-f]{32}`,
	`[0-9a-f]{32}-us[0-9]{1,2}`, `shp(at|ca|pa|ss)_[0-9a-fA-F]{32}`,
	`sq0atp-[0-9A-Za-z_-]{22}`, `sq0csp-[0-9A-Za-z_-]{43}`,
	// paket / altyapi
	`npm_[0-9A-Za-z]{36}`, `pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,}`, `dckr_pat_[0-9A-Za-z_-]{27}`,
	`dop_v1_[0-9a-f]{64}`, `hvs\.[0-9A-Za-z_-]{24,}`, `lin_api_[0-9A-Za-z]{40}`,
	`PMAK-[0-9a-f]{24}-[0-9a-f]{34}`, `ATATT3[0-9A-Za-z_=-]{100,}`, `glc_[0-9A-Za-z+/]{32,}`,
	`[0-9]{8,10}:AA[0-9A-Za-z_-]{33}`,
	// kimlik bilgili baglanti dizesi: mongodb://user:pass@host (her sema ayri dal: sabit onek
	// hizli arama saglar, bkz. model.Grep)
	connString("mongodb"), connString(`mongodb\+srv`), connString("postgres"), connString("postgresql"),
	connString("mysql"), connString("redis"), connString("rediss"), connString("amqp"), connString("amqps"),
	// Mapbox gizli token (sk.eyJ..; pk.eyJ.. herkese acik oldugu icin yok)
	`sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`,
	// JWT / PEM / PGP
	`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}`, `-----BEGIN [A-Z ]*PRIVATE KEY-----`,
	`-----BEGIN PGP PRIVATE KEY BLOCK-----`,
)

// connString kimlik bilgili baglanti dizesi dali: <sema>://kullanici:sifre@host. Sablon
// (${user}) ve tirnak / bosluk icermez.
func connString(scheme string) string {
	no := `[^:/@[:space:]"'` + "`" + `$\\{}]`
	return scheme + `://` + no + `*:` + no + `+@[^[:space:]"'` + "`" + `\\]+`
}

// DefaultSecretAssignRE: isim = "deger" seklindeki TUM tirnakli atamalar (isim listesi YOK).
// Ayiraclar:  key: "v"  key = "v"  "key":"v"  key === "v"  ("Authorization", "Bearer v")
var DefaultSecretAssignRE = `[A-Za-z0-9_$.-]+\\?` + jq + `?[[:space:]]*(:|=>|={1,3}|,)[[:space:]]*\\?` + jq +
	`((bearer|basic|token)[[:space:]]+)?` + "[^\"'`[:space:]\\\\]" + `{6,200}\\?` + jq

// DefaultSecretRoots: isim parcasi bunlardan biriyse isim "secret adi" sayilir.
var DefaultSecretRoots = alt(`key`, `secret`, `token`, `cred`, `creds`, `credential`, `credentials`, `pass`, `passwd`,
	`password`, `pwd`, `auth`, `bearer`, `sig`, `signature`, `salt`, `hmac`, `private`, `session`, `sas`, `jwt`, `cert`,
	`apikey`, `authorization`)

// DefaultSecretNameDeny: isim parcalarinda bunlardan biri varsa secret adi SAYILMAZ.
var DefaultSecretNameDeny = alt(`keycode`, `keyboard`, `keyname`, `storage`, `mode`, `type`, `label`, `placeholder`,
	`url`, `uri`, `endpoint`, `path`, `field`, `input`, `header`, `name`, `id`)

// DefaultUA indirmede kullanilan User-Agent.
const DefaultUA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
