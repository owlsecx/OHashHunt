package main

import (
	"fmt"
	"strconv"
	"strings"
)

type ident struct {
	Candidates []string
	Crackable  []string // algo names this tool can attempt
	Note       string
}

func identify(hash string) ident {
	h := strings.TrimSpace(hash)
	res := ident{}
	switch {
	case strings.HasPrefix(h, "$2a$"), strings.HasPrefix(h, "$2b$"), strings.HasPrefix(h, "$2y$"):
		res.Candidates = []string{"bcrypt (Blowfish, modular crypt)"}
		res.Note = "adaptive — not supported for cracking here"
		return res
	case strings.HasPrefix(h, "$1$"):
		res.Candidates = []string{"md5crypt ($1$)"}
		return res
	case strings.HasPrefix(h, "$5$"):
		res.Candidates = []string{"sha256crypt ($5$)"}
		return res
	case strings.HasPrefix(h, "$6$"):
		res.Candidates = []string{"sha512crypt ($6$)"}
		return res
	case strings.HasPrefix(h, "$argon2"):
		res.Candidates = []string{"Argon2 (PHC string)"}
		return res
	case strings.HasPrefix(h, "$pbkdf2"), strings.HasPrefix(h, "$pbkdf2-"):
		res.Candidates = []string{"PBKDF2 (PHC string)"}
		return res
	case strings.HasPrefix(h, "{SSHA}"):
		res.Candidates = []string{"SSHA (salted SHA-1, LDAP)"}
		return res
	case strings.HasPrefix(h, "{SHA}"):
		res.Candidates = []string{"SHA-1 (LDAP, base64)"}
		return res
	}
	if i := strings.IndexByte(h, ':'); i > 0 {
		left := h[:i]
		if isHex(left) {
			res.Note = "looks salted (hash:salt) — try salted cracking"
			switch len(left) {
			case 32:
				res.Candidates = []string{"salted MD5 (hash:salt)", "NTLM:salt", "LM:NTLM pair"}
				res.Crackable = []string{"md5", "sha1", "sha256"}
			case 40:
				res.Candidates = []string{"salted SHA-1 (hash:salt)"}
				res.Crackable = []string{"md5", "sha1", "sha256"}
			case 64:
				res.Candidates = []string{"salted SHA-256 (hash:salt)"}
				res.Crackable = []string{"md5", "sha1", "sha256"}
			default:
				res.Candidates = []string{"hash:salt (unknown left length)"}
			}
			return res
		}
	}
	if !isHex(h) {
		res.Candidates = []string{"non-hex / unknown encoding (maybe base64 or plain)"}
		return res
	}
	switch len(h) {
	case 16:
		res.Candidates = []string{"MySQL<=4.0 / CRC-64 / half-MD5"}
	case 32:
		res.Candidates = []string{"MD5", "NTLM", "MD4", "LM", "MD2"}
		res.Crackable = []string{"md5", "ntlm", "md4"}
	case 40:
		res.Candidates = []string{"SHA-1", "RIPEMD-160", "SHA0"}
		res.Crackable = []string{"sha1"}
	case 56:
		res.Candidates = []string{"SHA-224", "SHA3-224"}
		res.Crackable = []string{"sha224"}
	case 64:
		res.Candidates = []string{"SHA-256", "SHA3-256", "BLAKE2s-256", "Keccak-256"}
		res.Crackable = []string{"sha256"}
	case 96:
		res.Candidates = []string{"SHA-384", "SHA3-384"}
		res.Crackable = []string{"sha384"}
	case 128:
		res.Candidates = []string{"SHA-512", "SHA3-512", "Whirlpool", "BLAKE2b-512"}
		res.Crackable = []string{"sha512"}
	default:
		res.Candidates = []string{fmt.Sprintf("unknown (%d hex chars)", len(h))}
	}
	return res
}

// ============================================================
//  Actions
// ============================================================

func renderIdentify(h string, id ident) {
	kv("Input", trunc(h, 60))
	kv("Length", strconv.Itoa(len(h))+" chars")
	fmt.Println()
	okMsg("Likely candidates (most probable first):")
	for i, c := range id.Candidates {
		tag := ""
		if i == 0 {
			tag = col("  (best guess)", GRN)
		}
		fmt.Println("   " + col("•", CY) + " " + col(c, W) + tag)
	}
	if id.Note != "" {
		fmt.Println()
		info(id.Note)
	}
	if len(id.Crackable) > 0 {
		info("Crackable here via wordlist: " + strings.Join(id.Crackable, ", "))
	}
}
