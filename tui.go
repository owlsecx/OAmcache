package main

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// INTERACTIVE MODULES
// ═══════════════════════════════════════════════════════════════

var cache struct {
	path string
	d    *amData
}

func askHive() (string, *amData, bool) {
	section("Input")
	if cache.d != nil {
		hintMsg("Last hive: " + cache.path + "  (press Enter to reuse)")
	}
	var p string
	if cache.d != nil {
		p = cleanPath(ask("Amcache.hve path"))
		if p == "" {
			return cache.path, cache.d, true
		}
	} else {
		p = askFile("Amcache.hve path")
	}
	d, err := withSpinner("Parsing hive…", func() (*amData, error) { return loadAmcache(p) })
	if !handleErr(err) {
		return "", nil, false
	}
	cache.path, cache.d = p, d
	return p, d, true
}

func moduleParse(ctx context.Context) {
	printHeader("Analyze Amcache.hve — execution evidence & triage")
	hintMsg(`Usually at C:\Windows\AppCompat\Programs\Amcache.hve (copy it with its .LOG1/.LOG2 files).`)
	section("Input")
	p := askFile("Amcache.hve path")
	ioc := ""
	if askYN("Match against an IOC hash list (SHA-1, one per line)?", false) {
		ioc = askFile("IOC file")
	}
	r, d, err := withSpinner2("Parsing hive…", func() (*Report, *amData, error) { return runParse(p, ioc) })
	if handleErr(err) {
		cache.path, cache.d = p, d
		finishReport(r)
	}
}

func withSpinner2[A, B any](msg string, fn func() (A, B, error)) (A, B, error) {
	type pair struct {
		a A
		b B
	}
	res, err := withSpinner(msg, func() (pair, error) {
		a, b, err := fn()
		return pair{a, b}, err
	})
	return res.a, res.b, err
}

func moduleTimeline(ctx context.Context) {
	printHeader("Timeline — execution, installs and drivers")
	p, d, ok := askHive()
	if !ok {
		return
	}
	section("Filters (Enter = none)")
	from := ask("From date (YYYY-MM-DD)")
	to := ask("To date (YYYY-MM-DD)")
	grep := ask("Name/path contains")
	r, err := runTimeline(d, p, from, to, grep)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleSearch(ctx context.Context) {
	printHeader("Search Entries")
	p, d, ok := askHive()
	if !ok {
		return
	}
	finishReport(runSearch(d, p, askRequired("Name, path, SHA-1 or publisher")))
}

func moduleHashes(ctx context.Context) {
	printHeader("SHA-1 Export & IOC Match")
	p, d, ok := askHive()
	if !ok {
		return
	}
	if askYN("Match against an IOC file?", false) {
		iocs, err := loadIOCs(askFile("IOC file"))
		if !handleErr(err) {
			return
		}
		r := newReport("IOC Match", p)
		r.Add("IOC hashes", groupDigits(int64(len(iocs))))
		r.Note(hashNote)
		lostNote(r, d.h)
		hits := 0
		for _, f := range d.Files {
			if desc, ok := iocs[f.SHA1]; ok && f.SHA1 != "" {
				hits++
				r.AddFinding(Finding{ID: "AMC-IOC", Severity: SevCritical, Title: "IOC match: " + f.Name, Subject: f.Path,
					Evidence: "sha1=" + f.SHA1 + " last-write=" + fmtTime(f.KeyTime), Description: desc, ATTCK: []string{"T1204"}})
			}
		}
		for _, dr := range d.Drivers {
			if desc, ok := iocs[dr.SHA1]; ok && dr.SHA1 != "" {
				hits++
				r.AddFinding(Finding{ID: "AMC-IOC", Severity: SevCritical, Title: "IOC match (driver): " + dr.Name, Subject: dr.Path,
					Evidence: "sha1=" + dr.SHA1, Description: desc, ATTCK: []string{"T1068"}})
			}
		}
		r.AddHL("Matches", strconv.Itoa(hits))
		if hits == 0 {
			r.AddFinding(Finding{Severity: SevInfo, Title: "No IOC hash was found in this Amcache"})
		}
		finishReport(r)
		return
	}
	finishReport(runHashes(d, p))
}

func moduleApps(ctx context.Context) {
	printHeader("Installed Applications")
	p, d, ok := askHive()
	if ok {
		finishReport(runApps(d, p))
	}
}

func moduleDrivers(ctx context.Context) {
	printHeader("Drivers — signing & BYOVD check")
	p, d, ok := askHive()
	if ok {
		finishReport(runDrivers(d, p))
	}
}

// moduleExplorer browses any registry hive interactively.
func moduleExplorer(ctx context.Context) {
	printHeader("Hive Explorer — any registry hive")
	hintMsg("Works with Amcache.hve, NTUSER.DAT, SYSTEM, SOFTWARE, SAM, SECURITY, UsrClass.dat …")
	section("Input")
	p := askFile("Hive path")
	data, err := readHive(p)
	if !handleErr(err) {
		return
	}
	h, err := openHive(data)
	if !handleErr(err) {
		return
	}
	cur := `\`
	for {
		k := h.Root()
		if cur != `\` {
			k = k.Open(cur)
		}
		if k == nil {
			errMsg("Key not found: " + cur)
			cur = `\`
			continue
		}
		r := keyReport(p, cur, k)
		r.Print()
		fmt.Println()
		hintMsg(`Type a subkey name (or a path like Root\InventoryApplicationFile), ".." to go up, "/" for root, "s" to save, Enter to quit`)
		in := ask("Key [" + cur + "]")
		switch {
		case in == "":
			logResult("Hive Explorer", p, cur)
			return
		case in == "s":
			finishReport(r)
		case in == "..":
			if i := strings.LastIndex(strings.TrimRight(cur, `\`), `\`); i > 0 {
				cur = cur[:i]
			} else {
				cur = `\`
			}
		case in == "/" || in == `\`:
			cur = `\`
		default:
			next := strings.Trim(in, `\`)
			if cur != `\` && !strings.HasPrefix(in, `\`) {
				next = strings.Trim(cur, `\`) + `\` + next
			}
			if h.Root().Open(next) == nil {
				errMsg("No such key: " + next)
				continue
			}
			cur = `\` + next
		}
		clearScreen()
		printHeader("Hive Explorer — " + filepath.Base(p))
	}
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo Amcache.hve")
	hintMsg("A realistic hive with normal software plus planted attack artifacts — for training and tests.")
	data := demoHive()
	path := saveToLocation(data, "Amcache_demo.hve")
	if path == "" {
		return
	}
	logResult("Generate Demo", path, fmt.Sprintf("%d bytes", len(data)))
	if askYN("Analyze it now?", true) {
		r, d, err := runParse(path, "")
		if handleErr(err) {
			cache.path, cache.d = path, d
			finishReport(r)
		}
	}
}

func moduleReference(ctx context.Context) {
	printHeader("Amcache Reference")
	section("Keys (Windows 10/11)")
	table([]string{"Key", "Contains"}, [][]string{
		{`Root\InventoryApplicationFile`, "every executable seen: path, SHA-1 (FileId), publisher, version, link date"},
		{`Root\InventoryApplication`, "installed programs (MSI, Store, Add/Remove Programs)"},
		{`Root\InventoryDriverBinary`, "drivers: signing status, company, SHA-1"},
		{`Root\InventoryApplicationShortcut`, "Start-menu / desktop shortcuts"},
		{`Root\InventoryDevicePnp`, "plug-and-play devices (USB history)"},
		{`Root\File\{volume}\…`, "Windows 7/8 layout: value 15 = path, 101 = SHA-1, f = compile time"},
	}, []string{cCyan, cWhite})
	section("Detection rules")
	table([]string{"Flag", "Meaning", "ATT&CK"}, [][]string{
		{"MASQ", "system binary name (svchost, lsass…) outside System32", "T1036.005"},
		{"RENAMED", "OriginalFileName in the PE ≠ name on disk", "T1036.003"},
		{"TOOL", "known offensive / dual-use tool name", "T1003, T1219, T1567…"},
		{"DBLEXT", "invoice.pdf.exe style double extension", "T1036.007"},
		{"PATH", "Temp, Downloads, Recycle Bin, Public, PerfLogs …", "T1204.002"},
		{"UNC / DRIVE", "run from a network share / non-system drive", "T1021.002, T1091"},
		{"FUTURE", "PE link date in the future (forged timestamp)", "T1070.006"},
		{"BYOVD", "driver on the known-vulnerable list (loldrivers.io)", "T1068"},
		{"UNSIGNED", "driver without a valid signature", "T1014"},
		{"NOPUB", "executable without publisher information", "-"},
	}, []string{cOrange, cWhite, cDim})
	section("Caveats")
	hintMsg("An Amcache entry proves the file existed and was inventoried — not always that it ran.")
	hintMsg("Key last-write times approximate first-seen; corroborate with Prefetch, ShimCache and EVTX 4688.")
	hintMsg("Always analyse a copy, with its .LOG1/.LOG2 files, never the live system file.")
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Analyze Amcache.hve", "Execution evidence + triage findings", moduleParse},
		{"2", cGreen, "Timeline", "Executions, installs, drivers by time", moduleTimeline},
		{"3", cGreen, "Search", "Name, path, SHA-1, publisher", moduleSearch},
		{"4", cCyan, "SHA-1 Export / IOC", "Hash list or match an IOC file", moduleHashes},
		{"5", cCyan, "Applications", "Installed programs", moduleApps},
		{"6", cCyan, "Drivers", "Signing status, BYOVD check", moduleDrivers},
		{"7", cMagenta, "Hive Explorer", "Browse any registry hive", moduleExplorer},
		{"8", cMagenta, "Generate Demo Hive", "Training hive with planted artifacts", moduleDemo},
		{"9", cMagenta, "Reference", "Keys, detection rules, caveats", moduleReference},
		{"S", cYellow, "Settings", "Time zone, rows, OS components", moduleSettings},
		{"H", cYellow, "History", "View & search past analyses", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHERE TO FIND IT")
	h.Rows(`C:\Windows\AppCompat\Programs\Amcache.hve (+ .LOG1 / .LOG2)`,
		"Copy with FTK Imager, KAPE, or from a mounted image — the live file is locked.")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OAmcache --help",
		"OAmcache --file Amcache.hve                 (analysis + findings)",
		"OAmcache --file Amcache.hve --save report.sarif",
		"OAmcache --file Amcache.hve --timeline --from 2024-03-01 --save tl.csv",
		"OAmcache --file Amcache.hve --search mimikatz",
		"OAmcache --file Amcache.hve --hashes > sha1.txt",
		"OAmcache --file Amcache.hve --ioc bad_hashes.txt",
		"OAmcache --file Amcache.hve --apps | --drivers",
		`OAmcache --file NTUSER.DAT --key 'Software\Microsoft\Windows\CurrentVersion\Run'`,
		"OAmcache --demo Amcache_demo.hve")
	h.End()
}

// ═══════════════════════════════════════════════════════════════
// HELP BOX
// ═══════════════════════════════════════════════════════════════

type helpBox struct{ inner int }

func (h helpBox) Line(content string) {
	if visLen(content) > h.inner {
		content = trunc(stripANSI(content), h.inner)
	}
	fmt.Println(color("║", cCyan) + padRight(content, h.inner) + color("║", cCyan))
}

func (h helpBox) Sep() { fmt.Println(color("╠"+strings.Repeat("═", h.inner)+"╣", cCyan)) }

func (h helpBox) Hdr(t string) { h.Line(color(" ◈  "+t, cBold+cWhite)); h.Line("") }

func (h helpBox) Row(t string) { h.Line(color("  "+t, cDim)) }

func (h helpBox) End() { h.Line(""); h.Sep() }

func (h helpBox) Rows(t ...string) {
	for _, s := range t {
		h.Row(s)
	}
}

func showHelp(ctx context.Context) {
	w := min(terminalWidth(), 78)
	h := helpBox{inner: w - 2}
	fmt.Println()
	fmt.Println(color("╔"+strings.Repeat("═", h.inner)+"╗", cCyan))
	h.Line(color(fmt.Sprintf("  %s v%s  ─  %s", appName, appVersion, appTagline), cBold+cCyan))
	h.Line(color(fmt.Sprintf("  %s   │   %s", appAuthor, appWebsite), cDim))
	h.Sep()
	h.Hdr("MODULES")
	for _, m := range menuItems {
		if m.fn == nil {
			continue
		}
		d := ""
		if m.desc != "" {
			d = color("─ "+m.desc, cDim)
		}
		h.Line(fmt.Sprintf("  %s  %s %s", color("["+m.key+"]", m.clr), color(m.label, cWhite+cBold), d))
	}
	h.End()
	toolHelp(h)
	h.Hdr("SAVE RESULTS")
	h.Rows("After each operation you can save the report as TXT or JSON to:",
		"  [1] Default save directory (see Settings)",
		"  [2] Current working directory",
		"  [3] Home directory",
		"  [4] Any custom path you type",
		"You can also copy the result to the clipboard.",
		"Ctrl+C cancels a running operation and returns to the menu.")
	h.End()
	h.Hdr("FILES")
	h.Rows("History : "+historyFile, "Config  : "+configFile)
	h.Line("")
	fmt.Println(color("╚"+strings.Repeat("═", h.inner)+"╝", cCyan))
	fmt.Println()
}

// ═══════════════════════════════════════════════════════════════
// MAIN MENU & ENTRY POINT
// ═══════════════════════════════════════════════════════════════

type menuItem struct {
	key, clr, label, desc string
	fn                    func(context.Context)
}

func runModule(fn func(context.Context)) {
	ctx := beginOp()
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				restoreTerminal()
				switch rec.(type) {
				case cancelSignal:
					fmt.Println()
					warnMsg("Operation cancelled.")
				case eofSignal:
					panic(rec)
				default:
					fmt.Println()
					errMsg(fmt.Sprintf("Unexpected error: %v", rec))
					fmt.Println(color(string(debug.Stack()), cDim))
				}
			}
		}()
		fn(ctx)
	}()
	endOp()
	pause()
}

func mainMenu() {
	for {
		clearScreen()
		banner()
		lw := 0
		for _, m := range menuItems {
			lw = max(lw, visLen(m.label))
		}
		for _, m := range menuItems {
			d := ""
			if m.desc != "" {
				d = color("─ "+m.desc, cDim)
			}
			fmt.Printf("  %s  %s %s\n", color("["+m.key+"]", m.clr), color(padRight(m.label, lw), cWhite), d)
		}
		fmt.Println()
		fmt.Println(color(strings.Repeat("─", lineWidth()), cCyan))
		fmt.Print(color("[»] Select option: ", cYellow))
		choice := strings.ToUpper(strings.TrimSpace(readLine(context.Background())))
		if choice == "X" || choice == "Q" || choice == "EXIT" {
			fmt.Println(color("\n  [✔] Goodbye! — "+appWebsite+"\n", cGreen))
			return
		}
		var fn func(context.Context)
		for _, m := range menuItems {
			if m.key == choice {
				fn = m.fn
			}
		}
		if fn == nil {
			if choice != "" {
				errMsg(fmt.Sprintf("Unknown option '%s'. Type ? for help.", choice))
				time.Sleep(time.Second)
			}
			continue
		}
		clearScreen()
		runModule(fn)
	}
}
