package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func uiIdentify() {
	sectionHeader("Identify hash type")
	h := prompt("hash to identify")
	if h == "" {
		warnMsg("Nothing entered.")
		return
	}
	fmt.Println()
	renderIdentify(h, identify(h))
}

func uiCompute() {
	sectionHeader("Compute digests of a string")
	s := prompt("input string")
	fmt.Println()
	okMsg("Digests of: " + col(s, CY))
	fmt.Println()
	rows := [][]string{}
	for _, a := range algos {
		rows = append(rows, []string{a.name, a.fn(s)})
	}
	table([]string{"Algorithm", "Digest"}, rows)
}

func chooseAlgos(name string, sampleLen int) ([]*algo, error) {
	if name == "" || name == "auto" {
		c := algosForLen(sampleLen)
		if len(c) == 0 {
			return nil, fmt.Errorf("cannot auto-detect algorithm from length %d; pass one explicitly", sampleLen)
		}
		return c, nil
	}
	a := algoByName(name)
	if a == nil {
		return nil, fmt.Errorf("unsupported algorithm %q (have: %s)", name, algoNames())
	}
	return []*algo{a}, nil
}

func algoNames() string {
	var n []string
	for _, a := range algos {
		n = append(n, a.name)
	}
	return strings.Join(n, ", ")
}

func uiCrackOne() {
	sectionHeader("Crack a single hash")
	hraw := prompt("hash (or hash:salt)")
	if hraw == "" {
		warnMsg("Nothing entered.")
		return
	}
	a := prompt("algorithm (" + algoNames() + ", blank=auto)")
	wl := prompt("wordlist file path")
	words, err := loadLines(wl)
	if err != nil {
		errMsg(err.Error())
		return
	}
	t := parseTarget(hraw)
	chosen, err := chooseAlgos(a, len(t.Hash))
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	info(fmt.Sprintf("Loaded %s words. Algorithms: %s%s", humanInt(len(words)), algoLabel(chosen), saltLabel(t)))
	start := time.Now()
	crackBatch([]*target{t}, words, chosen, saltBoth, spinner())
	fmt.Print("\r\033[K")
	fmt.Println()
	if t.Plain != "" {
		okMsg("CRACKED")
		fmt.Println()
		table([]string{"Field", "Value"}, [][]string{
			{"Algorithm", t.Algo},
			{"Plaintext", col(t.Plain, GRN+B)},
			{"Hash", t.Hash},
			{"Salt", def(t.Salt, "(none)")},
			{"Time", time.Since(start).Round(time.Millisecond).String()},
		})
	} else {
		errMsg("Not found in wordlist")
		info("Tried " + humanInt(len(words)) + " words · " + time.Since(start).Round(time.Millisecond).String())
	}
}

func uiCrackFile() {
	sectionHeader("Crack a hash file")
	hf := prompt("hash file (one per line, hash or hash:salt)")
	wl := prompt("wordlist file path")
	hashes, err := loadLines(hf)
	if err != nil {
		errMsg(err.Error())
		return
	}
	words, err := loadLines(wl)
	if err != nil {
		errMsg(err.Error())
		return
	}
	var targets []*target
	for _, raw := range hashes {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		targets = append(targets, parseTarget(raw))
	}
	if len(targets) == 0 {
		warnMsg("No hashes to crack.")
		return
	}
	fmt.Println()
	info(fmt.Sprintf("Cracking %d hashes against %s words (single pass per algorithm) ...", len(targets), humanInt(len(words))))
	start := time.Now()
	n := crackBatch(targets, words, nil, saltBoth, spinner())
	fmt.Print("\r\033[K")
	fmt.Println()
	rows := [][]string{}
	for _, t := range targets {
		if t.Plain != "" {
			rows = append(rows, []string{trunc(t.Hash, 24), t.Algo, col(t.Plain, GRN)})
		} else {
			rows = append(rows, []string{trunc(t.Hash, 24), "?", col("[not found]", GY)})
		}
	}
	table([]string{"Hash", "Algo", "Plaintext"}, rows)
	fmt.Println()
	okMsg(fmt.Sprintf("Cracked %d / %d · %s", n, len(targets), time.Since(start).Round(time.Millisecond)))
}

func uiAutoCrack() {
	sectionHeader("Auto-crack (no wordlist needed)")
	hraw := prompt("hash (or hash:salt)")
	if hraw == "" {
		warnMsg("Nothing entered.")
		return
	}
	t := parseTarget(hraw)
	var extra []string
	if wl := prompt("extra wordlist (blank = built-ins only)"); wl != "" {
		if w, err := loadLines(wl); err == nil {
			extra = w
		} else {
			warnMsg(err.Error())
		}
	}
	fmt.Println()
	info("Built-in dictionary + common masks ...")
	start := time.Now()
	autoCrack([]*target{t}, nil, saltBoth, extra, spinner())
	fmt.Print("\r\033[K")
	fmt.Println()
	if t.Plain != "" {
		okMsg("CRACKED")
		fmt.Println()
		table([]string{"Field", "Value"}, [][]string{
			{"Algorithm", t.Algo},
			{"Plaintext", col(t.Plain, GRN+B)},
			{"Hash", t.Hash},
			{"Time", time.Since(start).Round(time.Millisecond).String()},
		})
	} else {
		errMsg("Not found — try a dedicated wordlist or a wider mask")
	}
}

func uiMaskCrack() {
	sectionHeader("Mask attack")
	hraw := prompt("hash (or hash:salt)")
	if hraw == "" {
		warnMsg("Nothing entered.")
		return
	}
	m := prompt("mask (?l ?u ?d ?s ?a ?h ?H, e.g. ?u?l?l?l?d?d)")
	cand, err := expandMask(m, maskCap)
	if err != nil {
		errMsg(err.Error())
		return
	}
	t := parseTarget(hraw)
	fmt.Println()
	info(fmt.Sprintf("Generated %s candidates from mask", humanInt(len(cand))))
	start := time.Now()
	crackBatch([]*target{t}, cand, nil, saltBoth, spinner())
	fmt.Print("\r\033[K")
	fmt.Println()
	if t.Plain != "" {
		okMsg("CRACKED")
		fmt.Println()
		table([]string{"Field", "Value"}, [][]string{
			{"Algorithm", t.Algo},
			{"Plaintext", col(t.Plain, GRN+B)},
			{"Hash", t.Hash},
			{"Time", time.Since(start).Round(time.Millisecond).String()},
		})
	} else {
		errMsg("Not found in the mask keyspace")
	}
}

func spinner() func(done, total int) {
	frames := []rune{'⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'}
	i := 0
	if noColor || !isatty() {
		return nil
	}
	return func(done, total int) {
		pct := 0
		if total > 0 {
			pct = done * 100 / total
		}
		fmt.Printf("\r  %s %d%%", col(string(frames[i%len(frames)]), CY), pct)
		i++
	}
}

func def(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

func algoLabel(c []*algo) string {
	var n []string
	for _, a := range c {
		n = append(n, a.name)
	}
	return strings.Join(n, "/")
}

func saltLabel(t *target) string {
	if t.Salt != "" {
		return "  (salted)"
	}
	return ""
}

func humanInt(n int) string {
	s := strconv.Itoa(n)
	var out []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			out = append(out, ',')
		}
		out = append(out, c)
	}
	return string(out)
}

type menuItem struct {
	name string
	desc string
	fn   func()
}

var menuItems = []menuItem{
	{"Identify hash", "Guess the type by structure/length", uiIdentify},
	{"Auto-crack", "Built-in dictionary + masks, no wordlist", uiAutoCrack},
	{"Mask attack", "Brute-force a hashcat-style mask", uiMaskCrack},
	{"Crack single hash", "Recover one hash with a wordlist", uiCrackOne},
	{"Crack hash file", "Batch crack, one pass per algorithm", uiCrackFile},
	{"Compute digests", "All algorithms of a string (incl. NTLM)", uiCompute},
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY))
		fmt.Println()
		for i, m := range menuItems {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(m.name, 20), W) + col("─ "+m.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 20), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 20), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			clear()
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(menuItems) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		menuItems[n-1].fn()
		pause()
	}
}
