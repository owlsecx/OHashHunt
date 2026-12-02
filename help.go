package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OHashHunt identifies hash types and recovers (cracks) them with a wordlist, for password-strength audits and CTFs. Given a hash it guesses the algorithm from its length and structure, then tries every word in your dictionary. It supports md5, ntlm, md4, sha1, sha224, sha256, sha384 and sha512, with optional salts.",
	"Cracking is single-pass and fast: the wordlist is read once and every target of the same algorithm is tested together. It can also print all digests of a string, which is handy for making test hashes.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Use [1] to identify an unknown hash, then [2] or [3] with a wordlist to crack it. [H] opens this help, [0] or a blank line quits.",
	"You need a wordlist file (one candidate per line), e.g. rockyou.txt. The tool never guesses passwords on its own.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Identify hash: paste a hash. Lists the most likely algorithms (by length and charset) and which of them this tool can crack."},
	{"2", "Crack single hash: enter the hash (or hash:salt), the algorithm (blank = auto-detect by length) and the wordlist path. Prints the password if a word matches."},
	{"3", "Crack hash file: enter a file of hashes (one per line) and a wordlist. Cracks them all in one pass per algorithm. Fastest for large lists."},
	{"4", "Compute digests: enter a string to see its md5, ntlm, md4, sha1 ... digests. Useful to create known hashes for testing."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Auto-detection goes by length, so md5 and ntlm (both 32 hex) can be confused. If a crack fails, force the type with the algorithm option (or --algo on the CLI)."},
	{"*", "For salted hashes, write them as hash:salt and set --salt-mode prefix | suffix | both to control how the salt is combined."},
	{"*", "This recovers only passwords already in your wordlist. A strong, unique password will not be found — that is the point of the audit. Use only on hashes you are authorised to test."},
}

func owlHelpCLI() { usage() }
