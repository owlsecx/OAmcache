package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// ENGINES
// ═══════════════════════════════════════════════════════════════

// readHive refuses devices and folders before reading.
func readHive(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.ReadFile(path)
}

func loadAmcache(path string) (*amData, error) {
	data, err := readHive(path)
	if err != nil {
		return nil, err
	}
	h, err := openHive(data)
	if err != nil {
		return nil, err
	}
	return extractAmcache(h)
}

func runParse(path, iocPath string) (*Report, *amData, error) {
	d, err := loadAmcache(path)
	if err != nil {
		return nil, nil, err
	}
	var iocs map[string]string
	if iocPath != "" {
		if iocs, err = loadIOCs(iocPath); err != nil {
			return nil, nil, fmt.Errorf("IOC file: %v", err)
		}
	}
	r := newReport("Amcache Analysis", path)
	hiveMetrics(r, d)
	osCount := 0
	for _, f := range d.Files {
		if f.IsOS {
			osCount++
		}
	}
	r.AddHL("Executables", fmt.Sprintf("%s  (%s OS components)", groupDigits(int64(len(d.Files))), groupDigits(int64(osCount))))
	r.Add("Applications", groupDigits(int64(len(d.Apps))))
	r.Add("Drivers", groupDigits(int64(len(d.Drivers))))
	if len(d.Shortcuts) > 0 {
		r.Add("Shortcuts", groupDigits(int64(len(d.Shortcuts))))
	}
	if iocs != nil {
		r.Add("IOC hashes loaded", groupDigits(int64(len(iocs))))
		r.Note(hashNote)
	}
	triage(d, r, iocs)
	if len(r.Findings) == 0 {
		title := "No suspicious execution artifacts found"
		if len(d.Files)+len(d.Drivers) == 0 {
			title, r.noGrade = "The hive lists no program and no driver: nothing could be checked", true
		}
		r.AddFinding(Finding{Severity: SevInfo, Title: title, Subject: path})
	}
	var rows [][]string
	for _, f := range d.Files {
		if f.IsOS && !CFG.ShowOS && len(f.Flags) == 0 {
			continue
		}
		rows = append(rows, []string{fmtTime(f.KeyTime), f.Name, f.Path, f.Publisher, f.SHA1, flagStr(f.Flags)})
	}
	r.SetWide([]string{"Last write", "Name", "Path", "Publisher", "SHA-1", "Flags"}, rows, CFG.Rows, 0, 28, 52, 22, 13)
	r.Note("Key last-write time ≈ first execution / installation time of the program (Amcache records it when the file is first seen). An entry proves that the file was there, not always that it ran.")
	if !CFG.ShowOS {
		r.Note("OS components are hidden unless flagged (toggle in Settings).")
	}
	return r, d, nil
}

func runTimeline(d *amData, path, from, to, grep string) (*Report, error) {
	var tFrom, tTo time.Time
	var err error
	if from != "" {
		if tFrom, err = time.Parse("2006-01-02", from); err != nil {
			return nil, fmt.Errorf("invalid --from date (use YYYY-MM-DD)")
		}
	}
	if to != "" {
		if tTo, err = time.Parse("2006-01-02", to); err != nil {
			return nil, fmt.Errorf("invalid --to date (use YYYY-MM-DD)")
		}
		tTo = tTo.Add(24 * time.Hour)
	}
	type ev struct {
		t                  time.Time
		kind, name, detail string
	}
	var evs []ev
	for _, f := range d.Files {
		evs = append(evs, ev{f.KeyTime, "execute", f.Name, f.Path})
	}
	for _, a := range d.Apps {
		evs = append(evs, ev{a.KeyTime, "install", a.Name, a.Publisher + " " + a.Version})
	}
	for _, dr := range d.Drivers {
		evs = append(evs, ev{dr.KeyTime, "driver", dr.Name, dr.Path})
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].t.Before(evs[j].t) })
	r := newReport("Amcache Timeline", path)
	var rows [][]string
	g := strings.ToLower(grep)
	for _, e := range evs {
		if (!tFrom.IsZero() && e.t.Before(tFrom)) || (!tTo.IsZero() && !e.t.Before(tTo)) {
			continue
		}
		if g != "" && !strings.Contains(strings.ToLower(e.name+" "+e.detail), g) {
			continue
		}
		clr := map[string]string{"execute": cCyan, "install": cGreen, "driver": cMagenta}[e.kind]
		rows = append(rows, []string{fmtTime(e.t), color(e.kind, clr), e.name, e.detail})
	}
	r.AddHL("Events", groupDigits(int64(len(rows))))
	if len(rows) > 0 {
		r.Add("Range", rows[0][0]+"  →  "+rows[len(rows)-1][0])
	}
	r.SetWide([]string{"Time", "Event", "Name", "Detail"}, rows, max(CFG.Rows, 200), 0, 0, 30, 60)
	lostNote(r, d.h)
	r.Note("Save as CSV to load the full timeline into Timeline Explorer or a spreadsheet.")
	return r, nil
}

func runSearch(d *amData, path, q string) *Report {
	r := newReport("Amcache Search", path)
	q = strings.ToLower(q)
	var rows [][]string
	for _, f := range d.Files {
		if strings.Contains(strings.ToLower(strings.Join([]string{f.Name, f.Path, f.SHA1, f.Publisher, f.Product, f.OrigName}, " ")), q) {
			rows = append(rows, []string{fmtTime(f.KeyTime), "file", f.Name, f.Path, f.SHA1})
		}
	}
	for _, a := range d.Apps {
		if strings.Contains(strings.ToLower(a.Name+" "+a.Publisher+" "+a.RootDir), q) {
			rows = append(rows, []string{fmtTime(a.KeyTime), "app", a.Name, a.RootDir, ""})
		}
	}
	for _, dr := range d.Drivers {
		if strings.Contains(strings.ToLower(dr.Name+" "+dr.Path+" "+dr.Company+" "+dr.SHA1), q) {
			rows = append(rows, []string{fmtTime(dr.KeyTime), "driver", dr.Name, dr.Path, dr.SHA1})
		}
	}
	r.Add("Query", q)
	r.AddHL("Matches", groupDigits(int64(len(rows))))
	r.SetLong([]string{"Last write", "Type", "Name", "Path", "SHA-1"}, rows, max(CFG.Rows, 200))
	lostNote(r, d.h)
	return r
}

const hashNote = "Windows hashes only the first 31,457,280 bytes: the SHA-1 of a larger file here is not the SHA-1 of the whole file."

func runHashes(d *amData, path string) *Report {
	r := newReport("SHA-1 Export", path)
	seen := map[string]bool{}
	var list []string
	var rows [][]string
	for _, f := range d.Files {
		if f.SHA1 != "" && !seen[f.SHA1] && !f.IsOS {
			seen[f.SHA1] = true
			list = append(list, f.SHA1)
			rows = append(rows, []string{f.SHA1, f.Name, f.Path})
		}
	}
	for _, dr := range d.Drivers {
		if dr.SHA1 != "" && !seen[dr.SHA1] {
			seen[dr.SHA1] = true
			list = append(list, dr.SHA1)
			rows = append(rows, []string{dr.SHA1, dr.Name, dr.Path})
		}
	}
	r.AddHL("Unique SHA-1", groupDigits(int64(len(list))))
	r.SetWide([]string{"SHA-1", "Name", "Path"}, rows, max(CFG.Rows, 200), 0, 0, 60)
	lostNote(r, d.h)
	r.Note(hashNote)
	r.Note("OS components are excluded. Paste the list into VirusTotal, MISP or your EDR hash search.")
	r.Copy = strings.Join(list, "\n") + "\n"
	return r
}

func runApps(d *amData, path string) *Report {
	r := newReport("Installed Applications", path)
	sort.SliceStable(d.Apps, func(i, j int) bool { return d.Apps[i].KeyTime.After(d.Apps[j].KeyTime) })
	var rows [][]string
	for _, a := range d.Apps {
		rows = append(rows, []string{fmtTime(a.KeyTime), a.Name, a.Version, a.Publisher, a.InstallDate, a.RootDir})
	}
	r.AddHL("Applications", groupDigits(int64(len(d.Apps))))
	r.SetWide([]string{"Last write", "Name", "Version", "Publisher", "Install date", "Folder"}, rows, max(CFG.Rows, 200), 0, 34, 16, 24, 0, 40)
	lostNote(r, d.h)
	return r
}

func runDrivers(d *amData, path string) *Report {
	r := newReport("Drivers", path)
	tmp := newReport("", "")
	triage(&amData{Drivers: d.Drivers}, tmp, nil)
	var rows [][]string
	for _, dr := range d.Drivers {
		signed := map[string]string{"1": color("yes", cGreen), "0": color("NO", cRed+cBold)}[dr.Signed]
		if signed == "" {
			signed = "?"
		}
		rows = append(rows, []string{fmtTime(dr.KeyTime), dr.Name, dr.Company, dr.Version, signed, dr.Path, flagStr(uniq(dr.Flags))})
	}
	r.AddHL("Drivers", groupDigits(int64(len(d.Drivers))))
	r.Findings = tmp.Findings
	r.SetWide([]string{"Last write", "Driver", "Company", "Version", "Signed", "Path", "Flags"}, rows, max(CFG.Rows, 200), 0, 0, 24, 0, 0, 44)
	lostNote(r, d.h)
	return r
}

func runBrowse(path, keyPath string) (*Report, error) {
	data, err := readHive(path)
	if err != nil {
		return nil, err
	}
	h, err := openHive(data)
	if err != nil {
		return nil, err
	}
	k := h.Root()
	if keyPath != "" && keyPath != `\` {
		if k = k.Open(keyPath); k == nil {
			return nil, fmt.Errorf("key not found: %s", keyPath)
		}
	}
	return keyReport(path, keyPath, k), nil
}

func keyReport(path, keyPath string, k *regKey) *Report {
	r := newReport("Hive Explorer", path+` :: \`+strings.Trim(keyPath, `\`))
	r.AddHL("Key", firstNonEmpty(k.Name, "(root)"))
	r.Add("Last write", fmtTime(k.LastWrite))
	subs := k.Subkeys()
	vals := k.Values()
	r.Add("Subkeys / values", fmt.Sprintf("%d / %d", len(subs), len(vals)))
	var rows [][]string
	for _, sk := range subs {
		rows = append(rows, []string{color("[key]", cCyan), sk.Name, "", fmtTime(sk.LastWrite)})
	}
	for _, v := range vals {
		name := v.Name
		if name == "" {
			name = "(default)"
		}
		tn := regTypeNames[v.Type]
		if tn == "" {
			tn = fmt.Sprintf("type %d", v.Type)
		}
		rows = append(rows, []string{color(tn, cMagenta), name, v.String(), ""})
	}
	r.SetWide([]string{"Type", "Name", "Data", "Last write"}, rows, CFG.Rows, 0, 0, 70)
	lostNote(r, k.h)
	return r
}
