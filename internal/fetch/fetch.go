// Package fetch HTTP istemcisi: elle izlenen yonlendirmeler, boyut sinirlari, hiz siniri ve
// indirilen icerigin siniflandirilmasi (JS mi, HTML soft-404 mu ...).
//
// Ilke: scope disi hosta istek ATILMAZ. Yonlendirme hedefi scope disindaysa ve o anki host
// ile ayni degilse yeni istek gonderilmez (Result.Err = ErrOutOfScope).
package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/umutguvenxyz/gong/internal/scope"
)

// MaxRedirects en fazla yonlendirme adimi.
const MaxRedirects = 5

// Yonlendirme hatalari (bash F_ERR).
const (
	ErrOutOfScope = "disari" // scope disina yonlendi
	ErrTooMany    = "cok"    // > 5 yonlendirme
)

// Client paylasilan HTTP istemcisi.
type Client struct {
	hc      *http.Client
	ua      string
	scope   *scope.Scope // istek kararlari icin KATI scope
	limiter *Limiter
}

// New istemci olusturur. rate: saniyede en fazla istek (0 = sinirsiz).
func New(ua string, sc *scope.Scope, rate int) *Client {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS10},
	}
	return &Client{
		hc: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		ua:      ua,
		scope:   sc.Strict(),
		limiter: NewLimiter(float64(rate)),
	}
}

// Request bir istegin ayarlari.
type Request struct {
	URL     string
	Method  string        // "" = GET
	Timeout time.Duration // istek basina toplam sure (curl --max-time)
	MaxSize int64         // govde siniri (curl --max-filesize); asilirsa TooBig
	Range   string        // "bytes=0-2047" (dogrulama)
	Limiter *Limiter      // nil = istemcinin genel siniri
}

// Result bir indirmenin sonucu (bash fetch F_*).
type Result struct {
	FinalURL    string // son istenen URL (yonlendirme sonrasi)
	Code        int    // 0 = baglanti yok / zaman asimi
	ContentType string
	Location    string // son yonlendirme hedefi (Err doluyken)
	Err         string // "" | ErrOutOfScope | ErrTooMany
	TooBig      bool   // govde MaxSize'i asti
	Body        []byte
	Header      http.Header
	NetErr      error
}

// Get istegi yapar; yonlendirmeleri ELLE izler.
func (c *Client) Get(ctx context.Context, r Request) *Result {
	res := &Result{FinalURL: r.URL}
	for hops := 0; ; hops++ {
		c.wait(ctx, r.Limiter)
		c.do(ctx, r, res)
		if res.Code < 300 || res.Code > 308 || res.Code == 304 || res.Code == 305 || res.Code == 306 {
			return res
		}
		loc := res.Header.Get("Location")
		if loc == "" {
			return res
		}
		next := resolve(res.FinalURL, loc)
		res.Location = next
		if hops+1 > MaxRedirects {
			res.Err = ErrTooMany
			return res
		}
		if scope.HostOf(next) != scope.HostOf(res.FinalURL) && !c.scope.InScope(next) {
			res.Err = ErrOutOfScope
			return res
		}
		res.FinalURL = next
	}
}

func (c *Client) wait(ctx context.Context, l *Limiter) {
	if l == nil {
		l = c.limiter
	}
	l.Wait(ctx)
}

func resolve(base, ref string) string {
	b, err := url.Parse(base)
	if err != nil {
		return ref
	}
	u, err := b.Parse(ref)
	if err != nil {
		return ref
	}
	return u.String()
}

// transient: curl --retry 1 gibi bir kez tekrar denenecek durum.
func transient(code int, err error) bool {
	if err != nil {
		var ne net.Error
		return errors.As(err, &ne) && ne.Timeout()
	}
	return code == 408 || code == 429 || code == 500 || code == 502 || code == 503 || code == 504
}

func (c *Client) do(ctx context.Context, r Request, res *Result) {
	for attempt := 0; attempt < 2; attempt++ {
		c.once(ctx, r, res)
		if attempt == 0 && transient(res.Code, res.NetErr) && ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		return
	}
}

func (c *Client) once(ctx context.Context, r Request, res *Result) {
	res.Code, res.ContentType, res.Body, res.Header, res.NetErr, res.TooBig = 0, "", nil, http.Header{}, nil, false
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(cctx, method, res.FinalURL, nil)
	if err != nil {
		res.NetErr = err
		return
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("Accept", "*/*")
	if r.Range != "" {
		req.Header.Set("Range", r.Range)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		res.NetErr = err
		return
	}
	defer resp.Body.Close()
	res.Code, res.Header = resp.StatusCode, resp.Header
	res.ContentType = resp.Header.Get("Content-Type")
	if method == http.MethodHead {
		return
	}
	max := r.MaxSize
	if max <= 0 {
		max = 1 << 62
	}
	if resp.ContentLength > max {
		res.TooBig = true
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if int64(len(body)) > max { // curl --max-filesize: govde alinmaz (dogrulamada Range yok sayildi demektir)
		res.TooBig = true
		return
	}
	if err != nil && len(body) == 0 {
		res.NetErr = err
		res.Code = 0
		return
	}
	res.Body = body
}

// Limiter basit hiz sinirlayici: ardisik istekler arasi en az 1/rate saniye.
type Limiter struct {
	mu    sync.Mutex
	every time.Duration
	next  time.Time
}

// NewLimiter rate <= 0 -> sinirsiz.
func NewLimiter(rate float64) *Limiter {
	if rate <= 0 {
		return &Limiter{}
	}
	return &Limiter{every: time.Duration(float64(time.Second) / rate)}
}

// Wait sira gelene kadar bekler (ctx iptalinde hemen doner).
func (l *Limiter) Wait(ctx context.Context) {
	if l == nil || l.every == 0 {
		return
	}
	l.mu.Lock()
	now := time.Now()
	at := l.next
	if at.Before(now) {
		at = now
	}
	l.next = at.Add(l.every)
	l.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
		case <-t.C:
		}
	}
}

// MediaType Content-Type'in ";" oncesi, bosluksuz, kucuk harf hali ("" ise "-").
func MediaType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	ct = strings.ToLower(strings.NewReplacer(" ", "", "\t", "").Replace(ct))
	if ct == "" {
		return "-"
	}
	return ct
}

// LooksHTML ilk 512 bayt (bosluksuz, kucuk harf) HTML imzasi tasiyor mu
// (<!doctype <html <head <body; JS sablonundaki <header sayilmaz).
func LooksHTML(b []byte) bool {
	if len(b) > 512 {
		b = b[:512]
	}
	s := bytes.ToLower(bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', 0:
			return -1
		}
		return r
	}, b))
	if bytes.Contains(s, []byte("<!doctype")) || bytes.Contains(s, []byte("<html")) || bytes.Contains(s, []byte("<body")) {
		return true
	}
	for i := bytes.Index(s, []byte("<head")); i >= 0; {
		if i+5 >= len(s) || s[i+5] != 'e' {
			return true
		}
		j := bytes.Index(s[i+5:], []byte("<head"))
		if j < 0 {
			break
		}
		i += 5 + j
	}
	return false
}
