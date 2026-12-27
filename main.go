// ============================================================
//
//	OHashHunt — Hash Identifier & Wordlist Cracker
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Identifies hash types by structure/length and recovers
//	plaintext from a wordlist for the digests it can compute:
//	MD4, MD5, SHA-1, SHA-224/256/384/512 and NTLM (MD4 of
//	UTF-16LE), plus salted md5/sha1/sha256 in hash:salt form.
//	The dictionary is indexed once per algorithm, so a whole
//	hash file is cracked in a single pass over the wordlist.
//	For authorized password audits, CTFs and recovery only.
//
// ============================================================
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

const APPNAME = "OHashHunt"

const SUITE = "Owl Password Suite"

const TAGLINE = "Hash Identifier & Wordlist Cracker"

const SUBLINE = "Identify · MD4/5 · SHA-1/224/256/384/512 · NTLM · salted · fast dictionary"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ============================================================
//  CLI
// ============================================================

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    Hash identifier + single-pass wordlist cracker. Algorithms: " + algoNames() + ".")
	fmt.Println("    Salts supported (hash:salt). For authorized password-strength audits and CTFs.")
	fmt.Println()
	sec("IDENTIFY / COMPUTE")
	fmt.Println("    --identify HASH   print the hash-type guess and exit")
	fmt.Println("    --compute STR     print all digests of STR and exit")
	fmt.Println()
	sec("CRACK")
	fmt.Println("    --hash HASH       single target (accepts hash:salt)")
	fmt.Println("    --hashfile PATH   file of hashes, one per line")
	fmt.Println("    --wordlist PATH   dictionary file (required to crack)")
	fmt.Println("    --algo NAME       force algorithm (" + algoNames() + "); default auto by length")
	fmt.Println("    --salt-mode M     prefix | suffix | both (default both)")
	fmt.Println()
	sec("OUTPUT")
	fmt.Println("    --json            machine-readable output")
	fmt.Println("    --no-color        disable ANSI colour")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --identify 5f4dcc3b5aa765d61d8327deb882cf99")
	fmt.Println("    " + APPNAME + " --compute \"correct horse\"")
	fmt.Println("    " + APPNAME + " --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist rockyou.txt")
	fmt.Println("    " + APPNAME + " --hashfile dump.txt --wordlist rockyou.txt --algo ntlm")
	fmt.Println("    " + APPNAME + " --hash 'd41...:s4lt' --wordlist words.txt --salt-mode suffix")
	fmt.Println("    " + APPNAME + " --hashfile dump.txt --wordlist words.txt --json > cracked.json")
	fmt.Println()
	rule()
}

func main() { os.Exit(run()) }

func run() int {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	var (
		identFlag = fs.String("identify", "", "")
		compute   = fs.String("compute", "", "")
		hash      = fs.String("hash", "", "")
		hashfile  = fs.String("hashfile", "", "")
		wordlist  = fs.String("wordlist", "", "")
		maskFlag  = fs.String("mask", "", "")
		autoFlag  = fs.Bool("auto", false, "")
		algoFlag  = fs.String("algo", "", "")
		saltMode  = fs.String("salt-mode", "both", "")
		jsonOut   = fs.Bool("json", false, "")
		nocol     = fs.Bool("no-color", false, "")
		self      = fs.Bool("selftest", false, "")
		demo      = fs.Bool("demo", false, "")
		ver       = fs.Bool("version", false, "")
	)
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *nocol {
		noColor = true
	}
	if *ver {
		fmt.Printf("%s %s\n", APPNAME, VERSION)
		return 0
	}
	if *self {
		return selftest()
	}
	if *demo {
		return demoRun()
	}
	fail := func(err error) int { errMsg(err.Error()); return 1 }

	if *identFlag != "" {
		id := identify(*identFlag)
		if *jsonOut {
			emitJSON(map[string]interface{}{"hash": *identFlag, "length": len(*identFlag), "candidates": id.Candidates, "crackable": id.Crackable, "note": id.Note})
			return 0
		}
		renderIdentify(*identFlag, id)
		return 0
	}

	if *compute != "" {
		if *jsonOut {
			m := map[string]string{}
			for _, a := range algos {
				m[a.name] = a.fn(*compute)
			}
			emitJSON(m)
			return 0
		}
		rows := [][]string{}
		for _, a := range algos {
			rows = append(rows, []string{a.name, a.fn(*compute)})
		}
		table([]string{"Algorithm", "Digest"}, rows)
		return 0
	}

	if *hash != "" || *hashfile != "" {
		var targets []*target
		if *hash != "" {
			targets = append(targets, parseTarget(*hash))
		}
		if *hashfile != "" {
			lines, err := loadLines(*hashfile)
			if err != nil {
				return fail(err)
			}
			for _, l := range lines {
				if strings.TrimSpace(l) != "" {
					targets = append(targets, parseTarget(l))
				}
			}
		}
		var chosen []*algo
		if *algoFlag != "" {
			a := algoByName(*algoFlag)
			if a == nil {
				return fail(fmt.Errorf("unsupported algorithm %q", *algoFlag))
			}
			chosen = []*algo{a}
		}
		sm := strings.ToLower(*saltMode)

		// Load any extra words from a wordlist (optional for --auto / --mask).
		var extra []string
		if *wordlist != "" {
			wl, err := loadLines(*wordlist)
			if err != nil {
				return fail(err)
			}
			extra = wl
		}

		var n int
		switch {
		case *autoFlag:
			n = autoCrack(targets, chosen, sm, extra, nil)
		case *maskFlag != "":
			cand, err := expandMask(*maskFlag, maskCap)
			if err != nil {
				return fail(err)
			}
			words := append(cand, extra...)
			n = crackBatch(targets, words, chosen, sm, nil)
		default:
			if *wordlist == "" {
				return fail(errors.New("--wordlist is required to crack (or use --auto / --mask)"))
			}
			n = crackBatch(targets, extra, chosen, sm, nil)
		}
		if *jsonOut {
			var out []map[string]string
			for _, t := range targets {
				out = append(out, map[string]string{"hash": t.Hash, "salt": t.Salt, "plaintext": t.Plain, "algo": t.Algo})
			}
			emitJSON(map[string]interface{}{"solved": n, "total": len(targets), "results": out})
			return 0
		}
		rows := [][]string{}
		for _, t := range targets {
			p := col("[not found]", GY)
			al := "?"
			if t.Plain != "" {
				p = col(t.Plain, GRN)
				al = t.Algo
			}
			rows = append(rows, []string{trunc(t.Hash, 24), al, p})
		}
		table([]string{"Hash", "Algo", "Plaintext"}, rows)
		okMsg(fmt.Sprintf("Cracked %d / %d", n, len(targets)))
		if n < len(targets) {
			return 1
		}
		return 0
	}

	mainMenu()
	return 0
}

func emitJSON(v interface{}) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}
