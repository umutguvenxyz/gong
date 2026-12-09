package crawl

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Passive arsiv kaynagi: domain listesi -> arsivdeki URL'ler.
type Passive interface {
	Name() string
	URLs(ctx context.Context, domains []string) ([]string, error)
}

// passiveJSRe arsiv satirlarindan JS URL'leri (bash: grep -aiE).
var passiveJSRe = regexp.MustCompile(`(?i)^https?://[^?#]*\.(m|c)?js([?#]|$)`)

// FilterJS arsiv ciktisindan sadece JS URL'lerini birakir.
func FilterJS(lines []string) []string {
	var out []string
	for _, l := range lines {
		if passiveJSRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

// DetectPassive kullanilacak pasif kaynagi secer: gau > waybackurls (ikili program, PATH'te)
// > yerlesik Wayback CDX istemcisi (ek arac gerektirmez).
func DetectPassive(ua string) Passive {
	for _, name := range []string{"gau", "waybackurls"} {
		if p, err := exec.LookPath(name); err == nil && isRealTool(name, p) {
			return &ExecPassive{Tool: name, Path: p}
		}
	}
	return &Wayback{UA: ua}
}

// isRealTool "gau" adli baska bir programi (orn. git alias betigi) elemek icin -h ciktisini
// kontrol eder.
func isRealTool(name, path string) bool {
	if name != "gau" {
		return true
	}
	out, _ := exec.Command(path, "-h").CombinedOutput()
	return bytes.Contains(out, []byte("--threads")) || bytes.Contains(out, []byte("--subs"))
}

// ExecPassive gau / waybackurls ikili programini calistirir (domainler stdin'den).
type ExecPassive struct{ Tool, Path string }

// Name kaynak adi.
func (e *ExecPassive) Name() string { return e.Tool }

// URLs araci calistirir.
func (e *ExecPassive) URLs(ctx context.Context, domains []string) ([]string, error) {
	args := []string{"-no-subs"}
	if e.Tool == "gau" {
		args = []string{"--threads", "5"}
	}
	cmd := exec.CommandContext(ctx, e.Path, args...)
	cmd.Stdin = strings.NewReader(strings.Join(domains, "\n") + "\n")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	lines := splitLines(out)
	if err != nil && len(lines) == 0 {
		return nil, fmt.Errorf("%s: %v: %s", e.Tool, err, lastLines(stderr.String(), 3))
	}
	return lines, nil
}

// Wayback yerlesik Wayback Machine CDX istemcisi (waybackurls -no-subs ile ayni sorgu).
type Wayback struct {
	UA      string
	BaseURL string // test icin; bos = https://web.archive.org
	Client  *http.Client
}

// Name kaynak adi.
func (w *Wayback) Name() string { return "wayback" }

// URLs her domain icin CDX sorgusu yapar (5 paralel).
func (w *Wayback) URLs(ctx context.Context, domains []string) ([]string, error) {
	base := w.BaseURL
	if base == "" {
		base = "https://web.archive.org"
	}
	hc := w.Client
	if hc == nil {
		hc = &http.Client{Timeout: 120 * time.Second}
	}
	var (
		mu   sync.Mutex
		all  []string
		errs []string
		wg   sync.WaitGroup
		sem  = make(chan struct{}, 5)
	)
	for _, d := range domains {
		wg.Add(1)
		sem <- struct{}{}
		go func(d string) {
			defer wg.Done()
			defer func() { <-sem }()
			q := base + "/cdx/search/cdx?url=" + url.QueryEscape(d+"/*") + "&output=txt&fl=original&collapse=urlkey"
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, q, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", w.UA)
			resp, err := hc.Do(req)
			if err != nil {
				mu.Lock()
				errs = append(errs, d+": "+err.Error())
				mu.Unlock()
				return
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
			mu.Lock()
			all = append(all, splitLines(b)...)
			mu.Unlock()
		}(d)
	}
	wg.Wait()
	if len(all) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("wayback: %s", lastLines(strings.Join(errs, "\n"), 3))
	}
	return all, nil
}

func splitLines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

// StaticPassive sabit URL listesi (testler / bash fakebin/gau karsiligi).
type StaticPassive struct{ Lines []string }

// Name kaynak adi.
func (s *StaticPassive) Name() string { return "static" }

// URLs listeyi dondurur.
func (s *StaticPassive) URLs(context.Context, []string) ([]string, error) { return s.Lines, nil }
