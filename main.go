// ============================================================
//
//	              OAmcache — Amcache Forensics
//	  REGF Parser | Execution Evidence | Timeline | IOCs
//	    Applications | Drivers | Hive Explorer | Triage
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 2.0.0  — Professional Edition
//	License : GPL-3.0
//	Go      : 1.21+  (standard library only)
//
//	Changelog v1.0.0
//	─────────────────────────────────────────────────────────
//	[NEW]  OWL Professional UI: cyan/magenta palette, ANSI
//	       Shadow banner, ◈ headers, ┌─ sections, help screen
//	[NEW]  Real Windows registry (REGF) parser: base block,
//	       checksum, hbins, nk/vk cells, lf/lh/li/ri lists,
//	       big-data (db) values, ASCII + UTF-16 names
//	[NEW]  Amcache extraction (Windows 10/11): files with SHA-1,
//	       path, publisher, version, link date, OS-component flag;
//	       installed applications; drivers with signing status;
//	       shortcuts; plus the legacy Windows 7/8 Root\File layout
//	[NEW]  Triage engine: masquerading system binaries, renamed
//	       tools (OriginalFileName ≠ Name), offensive tool names,
//	       remote-access tools, temp/download/recycle-bin paths,
//	       double extensions, unsigned and known-vulnerable
//	       drivers (BYOVD), future link dates — mapped to ATT&CK
//	[NEW]  Timeline, search, SHA-1 export and IOC hash matching
//	[NEW]  Generic Hive Explorer for any hive (NTUSER, SYSTEM…)
//	[NEW]  Demo hive generator for training and testing
//	[NEW]  Reports: TXT/JSON/Markdown/CSV/SARIF, clipboard,
//	       history, settings; full CLI mode
//	[FIX]  v1 only searched the raw bytes for keywords — it did
//	       not parse the hive and reported every 40-hex string
//	       as a "SHA1 candidate"
//	[REM]  340 generated catalog entries and unused helpers
//
// ============================================================
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
)

// ═══════════════════════════════════════════════════════════════
// CLI MODE
// ═══════════════════════════════════════════════════════════════

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OAmcache --file HIVE [ACTION] [OPTIONS]      (no arguments = interactive menu)")
	u.H("Actions (default: full analysis)")
	u.F("--timeline", "Chronological events (--from, --to, --grep)")
	u.F("--search TEXT", "Search names, paths, hashes, publishers")
	u.F("--hashes", "Print unique non-OS SHA-1 hashes")
	u.F("--ioc FILE", "Match SHA-1 hashes from FILE")
	u.F("--apps", "Installed applications")
	u.F("--drivers", "Drivers and signing status")
	u.F("--key PATH", "List a key of any hive (Hive Explorer)")
	u.F("--demo OUT", "Write a demo Amcache.hve")
	u.H("Options")
	u.F("--file PATH", "Hive file (Amcache.hve or any REGF hive)")
	u.F("--from / --to YYYY-MM-DD", "Timeline date range")
	u.F("--grep TEXT", "Timeline name/path filter")
	u.F("--all", "Include OS components in tables")
	u.F("--local", "Show local time instead of UTC")
	u.F("--rows N", "Table rows")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .json .md .csv .sarif .html")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.F("-h, --help", "Show this help")
	u.P("")
	u.P("Exit status: 0 = clean, 3 = HIGH/CRITICAL findings, 1 = error.")
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		file, search, ioc, key, demo, from, to, grep, saveFile           string
		timeline, hashes, apps, drivers, all, local, jsonOut, noCol, ver bool
		help                                                             bool
		rows                                                             int
	)
	fs.StringVar(&file, "file", "", "")
	fs.StringVar(&file, "f", "", "")
	fs.StringVar(&search, "search", "", "")
	fs.StringVar(&ioc, "ioc", "", "")
	fs.StringVar(&key, "key", "", "")
	fs.StringVar(&demo, "demo", "", "")
	fs.StringVar(&from, "from", "", "")
	fs.StringVar(&to, "to", "", "")
	fs.StringVar(&grep, "grep", "", "")
	fs.BoolVar(&timeline, "timeline", false, "")
	fs.BoolVar(&hashes, "hashes", false, "")
	fs.BoolVar(&apps, "apps", false, "")
	fs.BoolVar(&drivers, "drivers", false, "")
	fs.BoolVar(&all, "all", false, "")
	fs.BoolVar(&local, "local", false, "")
	fs.IntVar(&rows, "rows", 0, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&ver, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	switch {
	case help:
		cliUsage()
		return 0
	case ver:
		fmt.Println(appName, appVersion)
		return 0
	}
	if all {
		CFG.ShowOS = true
	}
	if local {
		CFG.LocalTime = true
	}
	if rows > 0 {
		CFG.Rows = rows
	}
	if demo != "" {
		data := demoHive()
		if err := os.WriteFile(cleanPath(demo), data, 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", fmt.Sprintf("%s bytes", groupDigits(int64(len(data)))))
		return cliFinish(r, nil, jsonOut, saveFile)
	}
	if file == "" && len(pos) > 0 {
		file = pos[0]
	}
	if file == "" {
		return cliFail("--file HIVE is required")
	}
	if !timeline && (from != "" || to != "" || grep != "") {
		return cliFail("--from, --to and --grep belong to --timeline")
	}
	if ioc != "" && (timeline || search != "" || hashes || apps || drivers || key != "") {
		return cliFail("--ioc belongs to the full analysis and cannot be combined with another action")
	}
	file = cleanPath(file)
	if key != "" {
		r, err := runBrowse(file, key)
		return cliFinish(r, err, jsonOut, saveFile)
	}
	var r *Report
	if timeline || search != "" || hashes || apps || drivers {
		d, err := loadAmcache(file)
		if err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		switch {
		case timeline:
			r, err = runTimeline(d, file, from, to, grep)
		case search != "":
			r = runSearch(d, file, search)
		case hashes:
			r = runHashes(d, file)
			if !jsonOut && saveFile == "" {
				fmt.Print(r.Copy)
				if len(d.h.lost) > 0 {
					fmt.Fprintf(os.Stderr, "%s: %d damaged entries, the list is not complete\n", appName, len(d.h.lost))
				}
				return 0
			}
		case apps:
			r = runApps(d, file)
		case drivers:
			r = runDrivers(d, file)
		}
		return withFindings(r, cliFinish(r, err, jsonOut, saveFile))
	}
	if ioc != "" {
		ioc = cleanPath(ioc)
	}
	r, _, err = runParse(file, ioc)
	return withFindings(r, cliFinish(r, err, jsonOut, saveFile))
}

// withFindings is the exit status: 3 when a finding is HIGH or CRITICAL.
func withFindings(r *Report, code int) int {
	if code == 0 && r != nil {
		for _, f := range r.Findings {
			if sevRank(f.Severity) >= 4 {
				return 3
			}
		}
	}
	return code
}

// ── CLI helpers ─────────────────────────────────────────────────

// parseArgs parses flags placed anywhere on the command line (Go's flag
// package stops at the first positional value) and returns the positionals.
// Everything after a literal "--" is positional.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var tail []string
	for i, a := range args {
		if a == "--" {
			args, tail = args[:i], args[i+1:]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return append(pos, tail...), nil
}

func cliFail(msg string) int {
	fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+msg)
	fmt.Fprintln(os.Stderr, color("    Run '"+appName+" --help' for usage.", cDim))
	return 2
}

// cliFinish prints a report (text or JSON), logs it and optionally saves it.
func cliFinish(r *Report, err error, jsonOut bool, saveFile string) int {
	restoreTerminal()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, color("\n[!] Cancelled.", cOrange))
			return 130
		}
		fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+err.Error())
		return 1
	}
	if r == nil {
		return 0
	}
	if jsonOut {
		fmt.Println(r.JSON())
	} else if !r.SkipPrint {
		r.Print()
		fmt.Println()
	}
	logResult(r.Test, r.Target, r.Summary())
	if saveFile != "" {
		content := r.export(formatFromExt(saveFile))
		target := cleanPath(saveFile)
		err := os.MkdirAll(filepath.Dir(target), 0o755)
		if err == nil {
			err = os.WriteFile(target, []byte(content), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, color("[✘] ", cRed+cBold)+"save failed: "+err.Error())
			return 1
		}
		if !jsonOut {
			okMsg("Saved → " + color(target, cCyan))
		}
	}
	if r.exitCode != 0 {
		return r.exitCode
	}
	return 0
}

type cliUsageWriter struct{}

func (cliUsageWriter) Title() {
	fmt.Println(color(fmt.Sprintf("%s v%s — %s", appName, appVersion, appTagline), cCyan+cBold))
	fmt.Println(color(appAuthor+"  │  "+appWebsite, cDim))
	fmt.Println()
}

func (cliUsageWriter) H(s string) { fmt.Println(); fmt.Println(color(s, cYellow+cBold)) }

func (cliUsageWriter) F(flag, desc string) {
	fmt.Printf("  %s %s\n", color(padRight(flag, 30), cGreen), color(desc, cWhite))
}

func (cliUsageWriter) E(s string) { fmt.Println("  " + color(s, cDim)) }

func (cliUsageWriter) P(s string) { fmt.Println(s) }

func main() {
	loadConfig()
	if len(os.Args) > 1 {
		os.Exit(cliMain(os.Args[1:]))
	}
	installSignals()
	defer restoreTerminal()
	defer func() {
		if rec := recover(); rec != nil {
			if _, ok := rec.(eofSignal); ok {
				fmt.Println(color("\n\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
				return
			}
			restoreTerminal()
			fmt.Println(color(fmt.Sprintf("\n  [✘] Fatal error: %v", rec), cRed))
			fmt.Println(string(debug.Stack()))
			os.Exit(1)
		}
	}()
	mainMenu()
}
