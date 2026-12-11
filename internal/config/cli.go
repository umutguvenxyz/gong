package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// UsageError hatali kullanim: mesaj + kullanim metni, cikis kodu 1.
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// Parse argumanlari ve env'i birlestirir. Bayraklar env'in ustune yazar.
//
//	gong <hedef|dosya|->... [-o dosya] [-l] [-v] [-q] [-w] [-h]
//
// Uzun adlar: --output --log --verbose --quiet --passive --help --noise --verify
// --keep-js --no-json --map-guess --no-ast --no-inline --sarif --diff F --ignore F
// --depth N --rate N --version
func Parse(args []string, get Getenv) (*Config, error) {
	c, err := LoadEnv(get)
	if err != nil {
		return nil, err
	}
	c.ArgString = strings.Join(args, " ")
	need := func(i int, name string) (string, error) {
		if i+1 >= len(args) {
			return "", &UsageError{Msg: name + " bir deger bekliyor"}
		}
		return args[i+1], nil
	}
	num := func(i int, name string) (int, error) {
		s, err := need(i, name)
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return 0, &UsageError{Msg: fmt.Sprintf("gecersiz sayi: %s %s", name, s)}
		}
		return n, nil
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		// --ad=deger bicimi (sadece deger alan uzun bayraklarda)
		if k, v, ok := strings.Cut(a, "="); ok && (k == "--output" || k == "--depth" || k == "--rate" || k == "--diff" || k == "--ignore") {
			args = append(args[:i:i], append([]string{k, v}, args[i+1:]...)...)
			a = k
		}
		switch a {
		case "-o", "--output":
			v, err := need(i, a)
			if err != nil {
				return nil, err
			}
			c.Output = v
			i++
		case "-l", "--log":
			c.Log = true
		case "-v", "--verbose":
			c.Verbose = true
		case "-q", "--quiet":
			c.Quiet = true
		case "-w", "--passive":
			c.Passive = true
		case "-h", "--help":
			c.Help = true
		case "--version":
			c.Version = true
		case "--noise":
			c.Gurultu = true
		case "--verify":
			c.Verify = true
		case "--keep-js":
			c.KeepJS = true
		case "--no-json":
			c.JSON = false
		case "--map-guess":
			c.MapGuess = true
		case "--no-ast":
			c.AST = false
		case "--no-inline":
			c.Inline = false
		case "--sarif":
			c.SARIF = true
		case "--diff":
			v, err := need(i, a)
			if err != nil {
				return nil, err
			}
			c.Diff = v
			i++
		case "--ignore":
			v, err := need(i, a)
			if err != nil {
				return nil, err
			}
			c.IgnoreFile, c.IgnoreExplicit = v, v != ""
			i++
		case "--depth":
			n, err := num(i, a)
			if err != nil {
				return nil, err
			}
			c.Depth = n
			i++
		case "--rate":
			n, err := num(i, a)
			if err != nil {
				return nil, err
			}
			c.Rate = n
			i++
		case "-":
			c.Targets = append(c.Targets, "-") // stdin (genel -* kuralindan ONCE)
		default:
			if strings.HasPrefix(a, "-") {
				return nil, &UsageError{Msg: "bilinmeyen secenek: " + a}
			}
			c.Targets = append(c.Targets, a)
		}
	}
	return c, nil
}

// IsUsage hata bir kullanim hatasi mi?
func IsUsage(err error) bool {
	var u *UsageError
	return errors.As(err, &u)
}
