package runner

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// logger terminal + -l log dosyasi (bash say / detail / sink).
type logger struct {
	mu      sync.Mutex
	out     io.Writer // terminal (stdout)
	errw    io.Writer // ilerleme satirlari (stderr)
	file    *bufio.Writer
	f       *os.File
	verbose bool
	quiet   bool
	start   time.Time
	now     func() time.Time
}

func newLogger(out, errw io.Writer, path string, verbose, quiet bool, now func() time.Time) (*logger, error) {
	l := &logger{out: out, errw: errw, verbose: verbose, quiet: quiet, now: now, start: now()}
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		l.f, l.file = f, bufio.NewWriterSize(f, 64*1024)
	}
	return l, nil
}

func (l *logger) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Flush()
		_ = l.f.Close()
		l.file = nil
	}
}

func (l *logger) toFile(s string) {
	if l.file != nil {
		l.file.WriteString(s + "\n")
	}
}

// say terminal + log.
func (l *logger) say(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.out, s)
	l.toFile(s)
}

// detail dosya basi ayrinti: log'a her zaman, terminale sadece -v.
func (l *logger) detail(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.toFile(s)
	if l.verbose {
		fmt.Fprintln(l.out, s)
	}
}

// term sadece terminale (-v'de gezilen her URL; log dosyasini sisirmez).
func (l *logger) term(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintln(l.out, s)
}

// logOnly sadece log dosyasina (bash: >> $LOG).
func (l *logger) logOnly(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.toFile(s)
}

// sink hata kuyrugu: -q'da sadece log'a; log kapaliysa kaybolmasin diye terminale.
func (l *logger) sink(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.toFile(s)
	if !(l.quiet && l.file != nil) {
		fmt.Fprintln(l.out, s)
	}
}

// ts [mm:ss] gecen sure.
func (l *logger) ts() string {
	s := int(l.now().Sub(l.start).Seconds())
	return fmt.Sprintf("[%02d:%02d]", s/60, s%60)
}

func (l *logger) elapsed() int { return int(l.now().Sub(l.start).Seconds()) }

// progressOn ilerleme cubugu gosterilsin mi (-q ve -v'de kapali).
func (l *logger) progressOn() bool { return !l.quiet && !l.verbose }

// progress canli ilerleme satiri: done() cagrilana kadar her 300 ms'de bir yazar.
func (l *logger) progress(label string, total int, count func() int) (done func()) {
	if !l.progressOn() {
		return func() {}
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	line := func(end string) {
		n := count()
		pct := 0
		if total > 0 {
			pct = n * 100 / total
		}
		l.mu.Lock()
		fmt.Fprintf(l.errw, "\r    %s %d/%d (%%%d)      %s", label, n, total, pct, end)
		l.mu.Unlock()
	}
	go func() {
		defer close(finished)
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				line("      \n")
				return
			case <-t.C:
				line("")
			}
		}
	}()
	return func() { close(stop); <-finished }
}
