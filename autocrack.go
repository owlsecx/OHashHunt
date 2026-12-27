package main

import (
	"fmt"
	"strings"
)

// ============================================================
//  Mask engine & auto-crack  (v2.0)
// ============================================================

const maskCap = 5_000_000 // safety cap on a single mask keyspace

var maskSets = map[string]string{
	"?l": "abcdefghijklmnopqrstuvwxyz",
	"?u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"?d": "0123456789",
	"?s": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
	"?h": "0123456789abcdef",
	"?H": "0123456789ABCDEF",
}

func init() {
	maskSets["?a"] = maskSets["?l"] + maskSets["?u"] + maskSets["?d"] + maskSets["?s"]
}

// expandMask turns a hashcat-style mask into the full candidate list, refusing
// anything whose keyspace exceeds cap so the tool never eats all memory.
func expandMask(mask string, cap int) ([]string, error) {
	if strings.TrimSpace(mask) == "" {
		return nil, fmt.Errorf("empty mask")
	}
	var sets [][]rune
	i := 0
	for i < len(mask) {
		if mask[i] == '?' && i+1 < len(mask) {
			if cs, ok := maskSets[mask[i:i+2]]; ok {
				sets = append(sets, []rune(cs))
				i += 2
				continue
			}
		}
		sets = append(sets, []rune{rune(mask[i])})
		i++
	}
	total := 1
	for _, s := range sets {
		total *= len(s)
		if total <= 0 || total > cap {
			return nil, fmt.Errorf("mask keyspace exceeds cap %s; narrow the mask", humanInt(cap))
		}
	}
	out := make([]string, 0, total)
	idx := make([]int, len(sets))
	for {
		var b strings.Builder
		for j := range sets {
			b.WriteRune(sets[j][idx[j]])
		}
		out = append(out, b.String())
		k := len(sets) - 1
		for k >= 0 {
			idx[k]++
			if idx[k] < len(sets[k]) {
				break
			}
			idx[k] = 0
			k--
		}
		if k < 0 {
			break
		}
	}
	return out, nil
}

// autoMasks are small, high-yield masks tried (cheapest first) after the
// built-in dictionary when running --auto. Each stays within maskCap.
var autoMasks = []string{"?d?d?d?d", "?d?d?d?d?d?d", "?l?l?l?l", "?l?l?l?l?d"}

// commonWords is a built-in list of the passwords most often seen in breaches,
// so --auto can crack weak hashes with no external wordlist.
var commonWords = []string{
	"123456", "password", "123456789", "12345678", "12345", "1234567", "1234567890",
	"qwerty", "abc123", "111111", "123123", "admin", "letmein", "welcome", "monkey",
	"1234", "dragon", "master", "login", "princess", "qwertyuiop", "solo", "passw0rd",
	"starwars", "123321", "666666", "7777777", "iloveyou", "sunshine", "football",
	"charlie", "aa123456", "donald", "password1", "qwerty123", "000000", "121212",
	"zaq1zaq1", "superman", "654321", "qazwsx", "michael", "Football", "password123",
	"baseball", "shadow", "ashley", "bailey", "trustno1", "jordan", "jennifer",
	"hunter", "buster", "soccer", "harley", "batman", "andrew", "tigger", "robert",
	"access", "love", "flower", "hello", "freedom", "whatever", "nicole", "ginger",
	"computer", "secret", "summer", "internet", "service", "canada", "hockey",
	"ranger", "daniel", "hannah", "maggie", "123qwe", "1q2w3e4r", "1qaz2wsx",
	"asdfgh", "zxcvbn", "qweasd", "admin123", "root", "toor", "changeme", "default",
	"test", "test123", "guest", "oracle", "cisco", "pass", "pass123", "google",
	"facebook", "michelle", "thomas", "jessica", "pepper", "amanda", "matthew",
	"chicken", "banana", "orange", "purple", "silver", "golden", "winter", "spring",
	"august", "november", "0123456789", "123abc", "a1b2c3", "passpass", "qwerty1",
	"P@ssw0rd", "Welcome1", "Admin123", "Passw0rd", "letmein1", "iloveyou1",
}

// autoCrack runs the dictionary pass (built-in + any extra words) and then falls
// back to the built-in masks for whatever is still unsolved.
func autoCrack(targets []*target, chosen []*algo, saltMode string, extra []string,
	onWord func(done, total int)) int {
	words := make([]string, 0, len(commonWords)+len(extra))
	words = append(words, commonWords...)
	words = append(words, extra...)
	n := crackBatch(targets, words, chosen, saltMode, onWord)
	for _, m := range autoMasks {
		var rem []*target
		for _, t := range targets {
			if t.Plain == "" {
				rem = append(rem, t)
			}
		}
		if len(rem) == 0 {
			break
		}
		cand, err := expandMask(m, maskCap)
		if err != nil {
			continue
		}
		n += crackBatch(rem, cand, chosen, saltMode, onWord)
	}
	return n
}
