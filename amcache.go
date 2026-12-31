package main

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// AMCACHE MODEL
// ═══════════════════════════════════════════════════════════════

type amFile struct {
	Path, Name, OrigName, SHA1, Publisher, Product, Version string
	LinkDate                                                string
	LinkTime                                                time.Time
	Size                                                    int64
	IsOS                                                    bool
	ProgramID, KeyName                                      string
	KeyTime                                                 time.Time
	Legacy                                                  bool
	Flags                                                   []string
}

type amApp struct {
	Name, Version, Publisher, InstallDate, Source, RootDir, Uninstall, ProgramID string
	KeyTime                                                                      time.Time
}

type amDriver struct {
	Name, Path, Company, Product, Version, SHA1, Service string
	Signed, Inbox, Kernel                                string
	KeyTime                                              time.Time
	Flags                                                []string
}

type amData struct {
	h         *hive
	Files     []*amFile
	Apps      []*amApp
	Drivers   []*amDriver
	Shortcuts []string
	Layout    string
	KeyCounts map[string]int
}

func cleanSHA1(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 44 && strings.HasPrefix(s, "0000") {
		s = s[4:]
	}
	if len(s) != 40 || strings.Trim(s, "0123456789abcdef") != "" {
		return ""
	}
	return s
}

func parseLinkDate(s string) time.Time {
	for _, l := range []string{"01/02/2006 15:04:05", "1/2/2006 15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(l, strings.TrimSpace(s)); err == nil {
			return t
		}
	}
	return time.Time{}
}

func extractAmcache(h *hive) (*amData, error) {
	root := h.Root()
	if root == nil {
		return nil, errors.New("hive has no root key")
	}
	d := &amData{h: h, KeyCounts: map[string]int{}}
	base := root.Sub("Root")
	if base == nil {
		base = root // some exports start one level lower
	}
	for _, sk := range base.Subkeys() {
		d.KeyCounts[sk.Name] = int(sk.nSub)
	}
	if k := base.Sub("InventoryApplicationFile"); k != nil {
		d.Layout = "Windows 10/11 (Inventory*)"
		for _, e := range k.Subkeys() {
			m := valueMap(e)
			f := &amFile{KeyName: e.Name, KeyTime: e.LastWrite,
				Path: vstr(m, "LowerCaseLongPath"), Name: vstr(m, "Name"), OrigName: vstr(m, "OriginalFileName"),
				SHA1: cleanSHA1(vstr(m, "FileId")), Publisher: vstr(m, "Publisher"), Product: vstr(m, "ProductName"),
				Version: firstNonEmpty(vstr(m, "Version"), vstr(m, "BinFileVersion")), LinkDate: vstr(m, "LinkDate"),
				ProgramID: vstr(m, "ProgramId")}
			if v, ok := m["size"]; ok {
				if n, ok := v.Uint(); ok {
					f.Size = int64(n)
				}
			}
			if v, ok := m["isoscomponent"]; ok {
				if n, ok := v.Uint(); ok && n != 0 {
					f.IsOS = true
				}
			}
			f.Path = normPath(f.Path)
			if f.Name == "" && f.Path != "" {
				f.Name = winBase(f.Path)
			}
			f.LinkTime = parseLinkDate(f.LinkDate)
			d.Files = append(d.Files, f)
		}
	}
	if k := base.Sub("File"); k != nil { // Windows 7/8 layout
		if d.Layout == "" {
			d.Layout = "Windows 7/8 (Root\\File)"
		} else {
			d.Layout += " + legacy Root\\File"
		}
		for _, vol := range k.Subkeys() {
			for _, e := range vol.Subkeys() {
				m := valueMap(e)
				f := &amFile{KeyName: vol.Name + `\` + e.Name, KeyTime: e.LastWrite, Legacy: true,
					Path: normPath(vstr(m, "15")), SHA1: cleanSHA1(vstr(m, "101")), Product: vstr(m, "0"),
					Publisher: vstr(m, "1"), Version: firstNonEmpty(vstr(m, "5"), vstr(m, "2")), ProgramID: vstr(m, "100")}
				f.Name = winBase(f.Path)
				if v, ok := m["6"]; ok {
					if n, ok := v.Uint(); ok {
						f.Size = int64(n)
					}
				}
				if v, ok := m["f"]; ok {
					if n, ok := v.Uint(); ok && n > 0 {
						f.LinkTime = time.Unix(int64(n), 0).UTC()
						f.LinkDate = f.LinkTime.Format("2006-01-02 15:04:05")
					}
				}
				d.Files = append(d.Files, f)
			}
		}
	}
	if k := base.Sub("InventoryApplication"); k != nil {
		for _, e := range k.Subkeys() {
			m := valueMap(e)
			d.Apps = append(d.Apps, &amApp{ProgramID: e.Name, KeyTime: e.LastWrite, Name: vstr(m, "Name"),
				Version: vstr(m, "Version"), Publisher: vstr(m, "Publisher"), InstallDate: vstr(m, "InstallDate"),
				Source: vstr(m, "Source"), RootDir: vstr(m, "RootDirPath"), Uninstall: vstr(m, "UninstallString")})
		}
	}
	if k := base.Sub("InventoryDriverBinary"); k != nil {
		for _, e := range k.Subkeys() {
			m := valueMap(e)
			dr := &amDriver{Path: normPath(e.Name), KeyTime: e.LastWrite, Name: vstr(m, "DriverName"),
				Company: vstr(m, "DriverCompany"), Product: vstr(m, "Product"), Version: vstr(m, "DriverVersion"),
				SHA1: cleanSHA1(vstr(m, "DriverId")), Service: vstr(m, "Service"),
				Signed: vstr(m, "DriverSigned"), Inbox: vstr(m, "DriverInBox"), Kernel: vstr(m, "DriverIsKernelMode")}
			if dr.Name == "" {
				dr.Name = winBase(dr.Path)
			}
			d.Drivers = append(d.Drivers, dr)
		}
	}
	if k := base.Sub("InventoryApplicationShortcut"); k != nil {
		for _, e := range k.Subkeys() {
			if p := vstr(valueMap(e), "ShortcutPath"); p != "" {
				d.Shortcuts = append(d.Shortcuts, p)
			} else {
				d.Shortcuts = append(d.Shortcuts, e.Name)
			}
		}
	}
	if d.Layout == "" {
		return nil, errors.New("no Amcache keys found (Root\\InventoryApplicationFile or Root\\File) — is this an Amcache.hve?")
	}
	sort.SliceStable(d.Files, func(i, j int) bool { return d.Files[i].KeyTime.After(d.Files[j].KeyTime) })
	return d, nil
}

func hiveMetrics(r *Report, d *amData) {
	h := d.h
	r.Add("Hive name", firstNonEmpty(h.Name, "(not set)"))
	r.Add("Format", fmt.Sprintf("REGF %d.%d · %s", h.Major, h.Minor, d.Layout))
	r.Add("Last written", fmtTime(h.LastWrite))
	chk := color("valid", cGreen)
	if !h.ChecksumOK {
		chk = color("MISMATCH", cRed)
	}
	r.Add("Header checksum", chk)
	if h.Dirty {
		r.Add("State", color("dirty — the newest entries are still in the .LOG1/.LOG2 files", cOrange))
		r.Note("This hive was copied while in use: replay its .LOG1/.LOG2 files with a registry tool first, or the newest entries are missing here.")
	}
	lostNote(r, h)
}

// lostNote names damage. A report about a damaged or empty hive gets no grade.
func lostNote(r *Report, h *hive) {
	if n := len(h.lost); n > 0 {
		r.Add("Damaged entries", color(strconv.Itoa(n), cRed+cBold))
		r.Note(fmt.Sprintf("%d entries of the hive could not be read: the file is damaged or cut off, so this report is not complete.", n))
		r.noGrade = true
	}
}
