package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ============================================================
//  Self-test & demo
// ============================================================

func selftest() int {
	pass, fail := 0, 0
	check := func(name string, cond bool, detail string) {
		if cond {
			pass++
			okMsg(name)
		} else {
			fail++
			errMsg(name + " — " + detail)
		}
	}
	sectionHeader("OHashHunt self-test")

	// Known cryptographic test vectors.
	check("md5(abc)", md5Hex("abc") == "900150983cd24fb0d6963f7d28e17f72", md5Hex("abc"))
	check("sha1(abc)", sha1Hex("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d", sha1Hex("abc"))
	check("sha224(abc)", sha224Hex("abc") == "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7", sha224Hex("abc"))
	check("sha256(abc)", sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha256Hex("abc"))
	check("sha384(abc)", sha384Hex("abc") == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", sha384Hex("abc"))
	check("sha512(abc)", strings.HasPrefix(sha512Hex("abc"), "ddaf35a193617abacc417349ae20413"), sha512Hex("abc"))
	check("md4(empty)", md4Hex("") == "31d6cfe0d16ae931b73c59d7e0c089c0", md4Hex(""))
	check("md4(abc)", md4Hex("abc") == "a448017aaf21d8525fc10ae87aa6729d", md4Hex("abc"))
	check("ntlm(password)", ntlmHash("password") == "8846f7eaee8fb117ad06bdd830b7586c", ntlmHash("password"))

	// Identification.
	check("identify md5-len", contains(identify("5f4dcc3b5aa765d61d8327deb882cf99").Candidates, "MD5"), "")
	check("identify sha1-len", contains(identify(sha1Hex("x")).Candidates, "SHA-1"), "")
	check("identify bcrypt", contains(identify("$2b$12$abcdefghijklmnopqrstuv").Candidates, "bcrypt (Blowfish, modular crypt)"), "")
	check("identify salted", strings.Contains(identify("5f4dcc3b5aa765d61d8327deb882cf99:na").Note, "salted"), "")

	// Cracking (batch, single pass per algo).
	words := []string{"foo", "bar", "password", "letmein", "admin", "hunter2"}
	t1 := parseTarget(md5Hex("password"))
	t2 := parseTarget(sha256Hex("hunter2"))
	t3 := parseTarget(ntlmHash("admin"))
	n := crackBatch([]*target{t1, t2, t3}, words, nil, saltBoth, nil)
	check("batch solved all 3", n == 3, strconv.Itoa(n))
	check("md5 password", t1.Plain == "password" && t1.Algo == "md5", t1.Plain+"/"+t1.Algo)
	check("sha256 hunter2", t2.Plain == "hunter2" && t2.Algo == "sha256", t2.Plain+"/"+t2.Algo)
	check("ntlm admin", t3.Plain == "admin" && t3.Algo == "ntlm", t3.Plain+"/"+t3.Algo)

	// Salted crack: H(word+salt).
	ts := &target{Raw: "x", Hash: md5Hex("letmein" + "s4lt"), Salt: "s4lt"}
	crackBatch([]*target{ts}, words, []*algo{algoByName("md5")}, saltSuffix, nil)
	check("salted md5 suffix", ts.Plain == "letmein", ts.Plain)

	// Not-found path.
	tn := parseTarget(md5Hex("not-in-list-zzz"))
	crackBatch([]*target{tn}, words, nil, saltBoth, nil)
	check("miss stays empty", tn.Plain == "", tn.Plain)

	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("All %d checks passed.", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d failed.", pass, fail))
	return 1
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func demoRun() int {
	clear()
	banner()
	sectionHeader("Demo — identify, compute, crack")
	secret := "hunter2"
	info("Secret plaintext for the demo: " + col(secret, CY))
	fmt.Println()
	okMsg("Digests:")
	rows := [][]string{}
	for _, a := range algos {
		rows = append(rows, []string{a.name, a.fn(secret)})
	}
	table([]string{"Algorithm", "Digest"}, rows)
	fmt.Println()
	h := md5Hex(secret)
	okMsg("Identify " + trunc(h, 20) + " →")
	renderIdentify(h, identify(h))
	fmt.Println()
	words := []string{"123456", "letmein", "hunter2", "trustno1"}
	targets := []*target{parseTarget(md5Hex(secret)), parseTarget(ntlmHash("letmein"))}
	n := crackBatch(targets, words, nil, saltBoth, nil)
	okMsg(fmt.Sprintf("Cracked %d/%d from a %d-word list:", n, len(targets), len(words)))
	tr := [][]string{}
	for _, t := range targets {
		tr = append(tr, []string{trunc(t.Hash, 20), t.Algo, col(t.Plain, GRN)})
	}
	table([]string{"Hash", "Algo", "Plaintext"}, tr)
	return 0
}
