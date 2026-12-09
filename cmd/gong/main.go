// Command gong: bug bounty / izinli pentest icin JavaScript kesif araci.
//
// Hedef domainlerin JS dosyalarini bulur, indirir ve icinden secret, endpoint, bulut
// servisi, hassas dosya referansi ve source map cikarir. Ayrinti: gong -h
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/umutguvenxyz/gong/internal/config"
	"github.com/umutguvenxyz/gong/internal/runner"
)

func main() {
	os.Exit(run())
}

func run() int {
	cfg, err := config.Parse(os.Args[1:], os.LookupEnv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		if config.IsUsage(err) {
			fmt.Fprint(os.Stderr, config.Usage())
		}
		return 1
	}
	if cfg.Help {
		fmt.Print(config.Usage())
		return 0
	}
	if cfg.Version {
		fmt.Println("gong " + config.Version)
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runner.Main(ctx, &runner.Options{
		Config:      cfg,
		Stdin:       os.Stdin,
		StdinIsPipe: !isTerminal(os.Stdin),
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
}

// isTerminal stdin bir terminal mi (pipe / dosya degil). Ek bagimlilik olmadan: karakter
// aygiti = terminal.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}
