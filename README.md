<h1 align="center">🦉 OAmcache</h1>

<p align="center"><b>Amcache Forensics & Registry Hive Parser</b><br/>
execution evidence · timeline · IOCs · drivers · hive explorer</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OAmcache/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Examine only Amcache / registry hives from systems you are authorised to analyse. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OAmcache is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OAmcache is an offline Amcache and registry-hive forensics tool written in Go. It reads Amcache.hve (and other REGF hives), builds execution timelines, searches names/paths/hashes, matches IOC lists, lists apps and drivers with signing status, and can explore any key — then export txt/json/md/csv/SARIF. One static binary, standard library only.

---

## 💭 Why I built this

Amcache is gold for execution evidence, but parsing it mid-IR meant juggling scripts and GUI tools. I wanted one offline binary that timelines the hive, matches IOC hashes, and still works as a general hive explorer when the case takes a turn. That is OAmcache.

— Khaled.s.Haddad

---

## ✨ Features

- **Amcache.hve parsing** — execution evidence with SHA-1 hashes
- **Timeline / search / IOC match** against your hash lists
- **Apps & drivers** with signing status
- **Hive explorer** for any REGF key path
- **Demo hive generator** for training
- txt / json / md / csv / SARIF / HTML export
- Interactive menu — standard library only, fully offline
- Damaged, cut-off or in-use hives are named as such and get no good grade
- Saved reports hold every row with whole paths and hashes

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OAmcache` from the
[v2.0.0 release](https://github.com/owlsecx/OAmcache/releases/tag/v2.0.0):

```bash
chmod +x OAmcache
./OAmcache
```

**From source:**

```bash
git clone https://github.com/owlsecx/OAmcache.git
cd OAmcache
go build -o OAmcache .
./OAmcache
```

---

## 🚀 Usage

```bash
# full analysis of a hive
OAmcache --file Amcache.hve

# chronological events in a date range
OAmcache --file Amcache.hve --timeline --from 2024-01-01 --to 2024-06-01

# match IOC SHA-1 hashes
OAmcache --file Amcache.hve --ioc hashes.txt --save hits.sarif

# explore any registry key
OAmcache --file SOFTWARE --key "Microsoft\\Windows\\CurrentVersion\\Run"

# write a training hive
OAmcache --demo /tmp/demo.hve

OAmcache --file Amcache.hve --save amcache.html   # one self-contained page
```

Run `OAmcache` with no flags for the interactive menu where available. `--help` lists every flag.

---

## 🗂️ Project layout

```
amcache.go
config.go
hive.go
html.go
report_html.go
hivewrite.go
main.go
prompt.go
report.go
run.go
triage.go
tui.go
ui.go
util.go
```

---

## 🔍 Transparency

OAmcache is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OAmcache/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
