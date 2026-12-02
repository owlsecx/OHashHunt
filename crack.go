package main

import (
	"bufio"
	"os"
	"strings"
)

// ============================================================
//  Cracking engine — index the wordlist once per algorithm
// ============================================================

type target struct {
	Raw   string
	Hash  string // lowercase hex digest
	Salt  string // "" if unsalted
	Plain string
	Algo  string
}

const (
	saltSuffix = "suffix" // hash = H(word + salt)
	saltPrefix = "prefix" // hash = H(salt + word)
	saltBoth   = "both"
)

// crackBatch recovers plaintexts for a set of targets with a single pass over
// the wordlist per algorithm (for unsalted targets). Salted targets are
// handled per-target. Returns the number solved.
func crackBatch(targets []*target, words []string, chosen []*algo, saltMode string, onWord func(done, total int)) int {
	solved := 0
	// When no algorithm is forced, try them all; the per-length filter below
	// keeps each pass cheap.
	tryAlgos := chosen
	if len(tryAlgos) == 0 {
		for i := range algos {
			tryAlgos = append(tryAlgos, &algos[i])
		}
	}
	// --- unsalted: build a lookup of outstanding hashes per algorithm ---
	for _, a := range tryAlgos {
		want := map[string]*target{}
		for _, t := range targets {
			if t.Plain != "" || t.Salt != "" {
				continue
			}
			if len(t.Hash) == a.hexLen {
				want[t.Hash] = t
			}
		}
		if len(want) == 0 {
			continue
		}
		for i, wd := range words {
			if onWord != nil && i%50000 == 0 {
				onWord(i, len(words))
			}
			hh := a.fn(wd)
			if t, ok := want[hh]; ok {
				t.Plain = wd
				t.Algo = a.name
				delete(want, hh)
				solved++
				if len(want) == 0 {
					break
				}
			}
		}
	}
	// --- salted: H(word±salt) per target ---
	for _, t := range targets {
		if t.Plain != "" || t.Salt == "" {
			continue
		}
		cand := chosen
		if len(cand) == 0 {
			cand = algosForLen(len(t.Hash))
		}
		for _, a := range cand {
			if len(t.Hash) != a.hexLen {
				continue
			}
			for _, wd := range words {
				var variants []string
				switch saltMode {
				case saltPrefix:
					variants = []string{a.fn(t.Salt + wd)}
				case saltSuffix:
					variants = []string{a.fn(wd + t.Salt)}
				default:
					variants = []string{a.fn(wd + t.Salt), a.fn(t.Salt + wd)}
				}
				for _, v := range variants {
					if v == t.Hash {
						t.Plain = wd
						t.Algo = a.name + "+salt"
						solved++
						break
					}
				}
				if t.Plain != "" {
					break
				}
			}
			if t.Plain != "" {
				break
			}
		}
	}
	return solved
}

func parseTarget(raw string) *target {
	raw = strings.TrimSpace(raw)
	t := &target{Raw: raw}
	if i := strings.IndexByte(raw, ':'); i > 0 && isHex(raw[:i]) {
		t.Hash = strings.ToLower(raw[:i])
		t.Salt = raw[i+1:]
	} else {
		t.Hash = strings.ToLower(raw)
	}
	return t
}

func loadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		out = append(out, strings.TrimRight(sc.Text(), "\r\n"))
	}
	return out, sc.Err()
}
