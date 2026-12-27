<h1 align="center">🦉 OHashHunt</h1>

<p align="center"><b>Hash Identifier & Wordlist Cracker</b><br/>
MD4 · MD5 · SHA-1/224/256/384/512 · NTLM · salted</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OPass-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OPass"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHashHunt/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Crack only hashes you own or have authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OHashHunt is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OHashHunt is an offline hash identifier & wordlist cracker written in Go. When a dump lands on my desk I want one answer: what is this hash, and does the wordlist I have already crack it. No GPU farm, no online lookup — just a small static binary that identifies the digest and runs a clean wordlist pass, salted or not. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

When a dump lands on my desk I want one answer: what is this hash, and does the wordlist I have already crack it. No GPU farm, no online lookup — just a small static binary that identifies the digest and runs a clean wordlist pass, salted or not. That is OHashHunt.

— Khaled.s.Haddad

---

## ✨ Features

- **Identify** MD4, MD5, SHA-1/224/256/384/512, NTLM and common salted forms
- **Wordlist cracking** with optional salt (prefix / suffix)
- **Auto crack** — crack with a built-in dictionary + masks, no wordlist needed (`--auto`)
- **Mask attack** — brute-force a Hashcat-style mask (`--mask`, charsets `?l ?u ?d ?s ?a ?h ?H`)
- Hash a string across every supported algorithm
- JSON output for scripting
- Interactive menu, demo and known-answer self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OHashHunt` from the
[v2.0.0 release](https://github.com/owlsecx/OHashHunt/releases/tag/v2.0.0):

```bash
chmod +x OHashHunt
./OHashHunt
```

**From source:**

```bash
git clone https://github.com/owlsecx/OHashHunt.git
cd OHashHunt
go build -o OHashHunt .
./OHashHunt
# or install it into your Go bin directory:
go install github.com/owlsecx/OHashHunt@latest
```

---

## 🚀 Usage

```bash
# identify a hash
OHashHunt --identify 5f4dcc3b5aa765d61d8327deb882cf99

# every digest of a string
OHashHunt --compute "correct horse"

# crack one hash against a wordlist
OHashHunt --hash 5f4dcc3b5aa765d61d8327deb882cf99 --wordlist rockyou.txt

# a file of NTLM hashes, JSON out
OHashHunt --hashfile dump.txt --wordlist rockyou.txt --algo ntlm --json

# auto crack with no wordlist (built-in dictionary + masks)
OHashHunt --hash 5f4dcc3b5aa765d61d8327deb882cf99 --auto

# mask attack
OHashHunt --hash 5f4dcc3b5aa765d61d8327deb882cf99 --mask '?l?l?l?l?d?d'
```

Run `OHashHunt` with no flags for the interactive menu. `--help` lists every flag.
---

## 🗂️ Project layout

```
main.go      flags, entry point and JSON output
ui.go        colours, banner, prompts and tables
hashes.go    the digest implementations and the algorithm table
identify.go  hash-type identification
crack.go     the wordlist cracking loop and salt handling
tui.go       interactive menu and screens
help.go      in-app help pages
selftest.go  known-answer tests and the demo
```

---

## 🔍 Transparency

OHashHunt is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHashHunt/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
