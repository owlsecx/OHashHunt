package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"unicode/utf16"
)

// ============================================================
//  MD4 (RFC 1320) — from scratch, for NTLM support
// ============================================================

func rotl(x uint32, n uint) uint32 { return (x << n) | (x >> (32 - n)) }

func md4Sum(msg []byte) [16]byte {
	a := uint32(0x67452301)
	b := uint32(0xefcdab89)
	c := uint32(0x98badcfe)
	d := uint32(0x10325476)

	ml := uint64(len(msg)) * 8
	msg = append(append([]byte{}, msg...), 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0x00)
	}
	lenBytes := make([]byte, 8)
	binary.LittleEndian.PutUint64(lenBytes, ml)
	msg = append(msg, lenBytes...)

	f := func(x, y, z uint32) uint32 { return (x & y) | (^x & z) }
	g := func(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }
	h := func(x, y, z uint32) uint32 { return x ^ y ^ z }

	for i := 0; i < len(msg); i += 64 {
		var Xb [16]uint32
		for j := 0; j < 16; j++ {
			Xb[j] = binary.LittleEndian.Uint32(msg[i+j*4 : i+j*4+4])
		}
		aa, bb, cc, dd := a, b, c, d

		r1s := []uint{3, 7, 11, 19}
		for j := 0; j < 16; j++ {
			k := j
			s := r1s[j%4]
			switch j % 4 {
			case 0:
				a = rotl(a+f(b, c, d)+Xb[k], s)
			case 1:
				d = rotl(d+f(a, b, c)+Xb[k], s)
			case 2:
				c = rotl(c+f(d, a, b)+Xb[k], s)
			case 3:
				b = rotl(b+f(c, d, a)+Xb[k], s)
			}
		}
		r2k := []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		r2s := []uint{3, 5, 9, 13}
		for j := 0; j < 16; j++ {
			k := r2k[j]
			s := r2s[j%4]
			switch j % 4 {
			case 0:
				a = rotl(a+g(b, c, d)+Xb[k]+0x5a827999, s)
			case 1:
				d = rotl(d+g(a, b, c)+Xb[k]+0x5a827999, s)
			case 2:
				c = rotl(c+g(d, a, b)+Xb[k]+0x5a827999, s)
			case 3:
				b = rotl(b+g(c, d, a)+Xb[k]+0x5a827999, s)
			}
		}
		r3k := []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		r3s := []uint{3, 9, 11, 15}
		for j := 0; j < 16; j++ {
			k := r3k[j]
			s := r3s[j%4]
			switch j % 4 {
			case 0:
				a = rotl(a+h(b, c, d)+Xb[k]+0x6ed9eba1, s)
			case 1:
				d = rotl(d+h(a, b, c)+Xb[k]+0x6ed9eba1, s)
			case 2:
				c = rotl(c+h(d, a, b)+Xb[k]+0x6ed9eba1, s)
			case 3:
				b = rotl(b+h(c, d, a)+Xb[k]+0x6ed9eba1, s)
			}
		}
		a += aa
		b += bb
		c += cc
		d += dd
	}
	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:], a)
	binary.LittleEndian.PutUint32(out[4:], b)
	binary.LittleEndian.PutUint32(out[8:], c)
	binary.LittleEndian.PutUint32(out[12:], d)
	return out
}

// NTLM hash = MD4(UTF-16LE(password))
func ntlmHash(pw string) string {
	u := utf16.Encode([]rune(pw))
	buf := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(buf[i*2:], r)
	}
	s := md4Sum(buf)
	return hex.EncodeToString(s[:])
}

func md5Hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func sha1Hex(s string) string { h := sha1.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

func sha224Hex(s string) string { h := sha256.Sum224([]byte(s)); return hex.EncodeToString(h[:]) }

func sha256Hex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func sha384Hex(s string) string { h := sha512.Sum384([]byte(s)); return hex.EncodeToString(h[:]) }

func sha512Hex(s string) string { h := sha512.Sum512([]byte(s)); return hex.EncodeToString(h[:]) }

func md4Hex(s string) string { h := md4Sum([]byte(s)); return hex.EncodeToString(h[:]) }

type algo struct {
	name   string
	hexLen int
	fn     func(string) string
}

var algos = []algo{
	{"md5", 32, md5Hex},
	{"ntlm", 32, ntlmHash},
	{"md4", 32, md4Hex},
	{"sha1", 40, sha1Hex},
	{"sha224", 56, sha224Hex},
	{"sha256", 64, sha256Hex},
	{"sha384", 96, sha384Hex},
	{"sha512", 128, sha512Hex},
}

func algoByName(n string) *algo {
	n = strings.ToLower(strings.TrimSpace(n))
	for i := range algos {
		if algos[i].name == n {
			return &algos[i]
		}
	}
	return nil
}

// algosForLen returns the candidate algorithms that produce a digest of the
// given hex length (used for auto mode).
func algosForLen(n int) []*algo {
	var out []*algo
	for i := range algos {
		if algos[i].hexLen == n {
			out = append(out, &algos[i])
		}
	}
	return out
}

// ============================================================
//  Hash identification
// ============================================================

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range strings.ToLower(s) {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
