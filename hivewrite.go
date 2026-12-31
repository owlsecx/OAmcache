package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// ═══════════════════════════════════════════════════════════════
// DEMO HIVE WRITER (for training and self-tests)
// ═══════════════════════════════════════════════════════════════

type wValue struct {
	name string
	typ  uint32
	data []byte
}

type wKey struct {
	name string
	t    time.Time
	vals []wValue
	subs []*wKey
}

func (k *wKey) add(name string, t time.Time) *wKey {
	c := &wKey{name: name, t: t}
	k.subs = append(k.subs, c)
	return c
}

func sz(name, s string) wValue {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2+2)
	for i, x := range u {
		binary.LittleEndian.PutUint16(b[i*2:], x)
	}
	return wValue{name, regSZ, b}
}

func dword(name string, v uint32) wValue {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return wValue{name, regDWORD, b}
}

func qword(name string, v uint64) wValue {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return wValue{name, regQWORD, b}
}

type hiveWriter struct{ buf []byte }

// alloc stores a cell and returns its hive-relative offset.
func (w *hiveWriter) alloc(data []byte) uint32 {
	size := (len(data) + 4 + 7) &^ 7
	off := uint32(len(w.buf))
	cell := make([]byte, size)
	binary.LittleEndian.PutUint32(cell, uint32(-int32(size)))
	copy(cell[4:], data)
	w.buf = append(w.buf, cell...)
	return off
}

func toFiletime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano()/100) + 116444736000000000
}

func (w *hiveWriter) writeKey(k *wKey, parent uint32, root bool) uint32 {
	name := []byte(k.name)
	nk := make([]byte, 76+len(name))
	copy(nk, "nk")
	flags := uint16(0x0020)
	if root {
		flags |= 0x0004 | 0x0008
	}
	binary.LittleEndian.PutUint16(nk[2:], flags)
	binary.LittleEndian.PutUint64(nk[4:], toFiletime(k.t))
	binary.LittleEndian.PutUint32(nk[16:], parent)
	binary.LittleEndian.PutUint32(nk[28:], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(nk[32:], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(nk[40:], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(nk[44:], 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(nk[48:], 0xFFFFFFFF)
	binary.LittleEndian.PutUint16(nk[72:], uint16(len(name)))
	copy(nk[76:], name)
	self := w.alloc(nk)
	at := func(o int) int { return int(self) + 4 + o }
	if len(k.vals) > 0 {
		var offs []uint32
		for _, v := range k.vals {
			vk := make([]byte, 20+len(v.name))
			copy(vk, "vk")
			binary.LittleEndian.PutUint16(vk[2:], uint16(len(v.name)))
			binary.LittleEndian.PutUint32(vk[12:], v.typ)
			binary.LittleEndian.PutUint16(vk[16:], 1)
			copy(vk[20:], v.name)
			if len(v.data) <= 4 {
				binary.LittleEndian.PutUint32(vk[4:], uint32(len(v.data))|0x80000000)
				var res [4]byte
				copy(res[:], v.data)
				copy(vk[8:12], res[:])
			} else {
				binary.LittleEndian.PutUint32(vk[4:], uint32(len(v.data)))
				binary.LittleEndian.PutUint32(vk[8:], w.alloc(v.data))
			}
			offs = append(offs, w.alloc(vk))
		}
		list := make([]byte, 4*len(offs))
		for i, o := range offs {
			binary.LittleEndian.PutUint32(list[i*4:], o)
		}
		lo := w.alloc(list)
		binary.LittleEndian.PutUint32(w.buf[at(36):], uint32(len(offs)))
		binary.LittleEndian.PutUint32(w.buf[at(40):], lo)
	}
	if len(k.subs) > 0 {
		sort.Slice(k.subs, func(i, j int) bool { return strings.ToUpper(k.subs[i].name) < strings.ToUpper(k.subs[j].name) })
		var offs []uint32
		for _, s := range k.subs {
			offs = append(offs, w.writeKey(s, self, false))
		}
		lf := make([]byte, 4+8*len(offs))
		copy(lf, "lf")
		binary.LittleEndian.PutUint16(lf[2:], uint16(len(offs)))
		for i, o := range offs {
			binary.LittleEndian.PutUint32(lf[4+i*8:], o)
			copy(lf[8+i*8:12+i*8], (k.subs[i].name + "\x00\x00\x00\x00")[:4])
		}
		lo := w.alloc(lf)
		binary.LittleEndian.PutUint32(w.buf[at(20):], uint32(len(offs)))
		binary.LittleEndian.PutUint32(w.buf[at(28):], lo)
	}
	return self
}

// buildHive serialises a key tree into a valid REGF file.
func buildHive(root *wKey, fileName string) []byte {
	w := &hiveWriter{buf: make([]byte, 32)} // hbin header placeholder
	rootOff := w.writeKey(root, 0xFFFFFFFF, true)
	// pad the bin to a 4 KiB multiple with one free cell
	if rem := len(w.buf) % 4096; rem != 0 {
		free := 4096 - rem
		if free < 8 {
			free += 4096
		}
		cell := make([]byte, free)
		binary.LittleEndian.PutUint32(cell, uint32(free))
		w.buf = append(w.buf, cell...)
	}
	binSize := uint32(len(w.buf))
	copy(w.buf, "hbin")
	binary.LittleEndian.PutUint32(w.buf[8:], binSize)
	binary.LittleEndian.PutUint64(w.buf[20:], toFiletime(root.t))
	base := make([]byte, 4096)
	copy(base, "regf")
	binary.LittleEndian.PutUint32(base[4:], 1)
	binary.LittleEndian.PutUint32(base[8:], 1)
	binary.LittleEndian.PutUint64(base[12:], toFiletime(root.t))
	binary.LittleEndian.PutUint32(base[20:], 1)
	binary.LittleEndian.PutUint32(base[24:], 5)
	binary.LittleEndian.PutUint32(base[32:], 1)
	binary.LittleEndian.PutUint32(base[36:], rootOff)
	binary.LittleEndian.PutUint32(base[40:], binSize)
	binary.LittleEndian.PutUint32(base[44:], 1)
	u := utf16.Encode([]rune(fileName))
	for i := 0; i < len(u) && i < 31; i++ {
		binary.LittleEndian.PutUint16(base[48+i*2:], u[i])
	}
	var x uint32
	for i := 0; i < 508; i += 4 {
		x ^= binary.LittleEndian.Uint32(base[i:])
	}
	binary.LittleEndian.PutUint32(base[508:], x)
	return append(base, w.buf...)
}

func demoHive() []byte {
	t0 := time.Now().UTC().Add(-21 * 24 * time.Hour).Truncate(time.Second)
	at := func(days, hours float64) time.Time {
		return t0.Add(time.Duration((days*24 + hours) * float64(time.Hour)))
	}
	root := &wKey{name: "{11517B7C-E79D-4e20-961B-75A811715ADD}", t: at(21, 0)}
	r := root.add("Root", at(21, 0))
	files := r.add("InventoryApplicationFile", at(21, 0))
	type fe struct {
		name, orig, path, pub, product, ver, link string
		days, hours                               float64
		os                                        bool
	}
	user := `c:\users\amira`
	list := []fe{
		{"chrome.exe", "chrome.exe", `c:\program files\google\chrome\application\chrome.exe`, "Google LLC", "Google Chrome", "126.0.6478.127", "06/28/2024 22:10:01", 0.2, 9, false},
		{"winword.exe", "WinWord.exe", `c:\program files\microsoft office\root\office16\winword.exe`, "Microsoft Corporation", "Microsoft Office", "16.0.17628.20144", "06/05/2024 17:31:11", 1, 10, false},
		{"notepad.exe", "NOTEPAD.EXE", `c:\windows\system32\notepad.exe`, "Microsoft Corporation", "Microsoft Windows", "10.0.22621.3672", "01/01/2024 00:00:00", 0.5, 2, true},
		{"code.exe", "Code.exe", user + `\appdata\local\programs\microsoft vs code\code.exe`, "Microsoft Corporation", "Visual Studio Code", "1.90.2", "06/18/2024 05:12:40", 2, 8, false},
		{"7zfm.exe", "7zFM.exe", `c:\program files\7-zip\7zfm.exe`, "Igor Pavlov", "7-Zip", "23.01", "06/20/2023 00:00:00", 3, 11, false},
		{"teams.exe", "Teams.exe", user + `\appdata\local\microsoft\teams\current\teams.exe`, "Microsoft Corporation", "Microsoft Teams", "1.7.00.13456", "05/02/2024 03:20:10", 4, 9, false},
		{"invoice_2024.pdf.exe", "setup.exe", user + `\downloads\invoice_2024.pdf.exe`, "", "", "1.0.0.0", "03/10/2024 11:02:31", 14, 15.2, false},
		{"update.exe", "mimikatz.exe", user + `\appdata\local\temp\update.exe`, "", "mimikatz", "2.2.0.0", "09/19/2022 15:44:56", 14, 15.6, false},
		{"svchost.exe", "svchost.exe", user + `\appdata\roaming\microsoft\svchost.exe`, "", "", "10.0.19041.1", "11/02/2031 08:00:00", 14, 15.9, false},
		{"rclone.exe", "rclone.exe", `c:\programdata\sync\rclone.exe`, "", "Rclone", "1.66.0", "03/10/2024 12:00:00", 15, 2.5, false},
		{"anydesk.exe", "AnyDesk.exe", user + `\downloads\anydesk.exe`, "philandro Software GmbH", "AnyDesk", "8.0.9", "02/22/2024 09:00:00", 13, 22, false},
		{"psexec64.exe", "psexec.c", `c:\perflogs\psexec64.exe`, "Sysinternals - www.sysinternals.com", "Sysinternals PsExec", "2.43", "04/11/2023 10:15:00", 15, 3.1, false},
		{"adfind.exe", "AdFind.exe", `c:\users\public\adfind.exe`, "", "AdFind", "1.57.0", "10/05/2023 14:00:00", 14, 16.4, false},
		{"tool.exe", "tool.exe", `e:\tools\tool.exe`, "", "", "1.0.0.0", "01/15/2024 08:30:00", 10, 13, false},
	}
	for _, f := range list {
		k := files.add(fmt.Sprintf("%016x", uint64(len(f.path))*0x9E3779B97F4A7C15^uint64(len(f.name))), at(f.days, f.hours))
		sha := fmt.Sprintf("0000%040x", []byte(f.path)[:min(20, len(f.path))])
		if f.name == "svchost.exe" {
			sha = "0000" + "aa3e7b8d1a2f9e4c5b6d7e8f9a0b1c2d3e4f5a6b"
		}
		k.vals = []wValue{sz("ProgramId", "0000f519feec486de87ed73cb92d3cac802400000000"), sz("FileId", sha),
			sz("LowerCaseLongPath", f.path), sz("Name", f.name), sz("OriginalFileName", f.orig), sz("Publisher", f.pub),
			sz("Version", f.ver), sz("BinFileVersion", f.ver), sz("ProductName", f.product), sz("LinkDate", f.link),
			sz("BinaryType", "pe64_amd64"), qword("Size", uint64(len(f.path)*4096)), dword("IsOsComponent", map[bool]uint32{true: 1}[f.os])}
	}
	apps := r.add("InventoryApplication", at(21, 0))
	for _, a := range [][5]string{
		{"Google Chrome", "126.0.6478.127", "Google LLC", "06/28/2024 00:00:00", `c:\program files\google\chrome\application`},
		{"Microsoft 365 Apps", "16.0.17628.20144", "Microsoft Corporation", "05/10/2024 00:00:00", `c:\program files\microsoft office`},
		{"AnyDesk", "8.0.9", "philandro Software GmbH", "", `c:\program files (x86)\anydesk`},
		{"7-Zip 23.01 (x64)", "23.01", "Igor Pavlov", "06/20/2023 00:00:00", `c:\program files\7-zip`},
	} {
		k := apps.add("0000"+strings.Repeat(string(rune('a'+len(a[0])%6)), 40), at(13, float64(len(a[0])%24)))
		k.vals = []wValue{sz("Name", a[0]), sz("Version", a[1]), sz("Publisher", a[2]), sz("InstallDate", a[3]),
			sz("RootDirPath", a[4]), sz("Source", "AddRemoveProgram"), sz("Type", "Application")}
	}
	drv := r.add("InventoryDriverBinary", at(21, 0))
	for _, d := range [][6]string{
		{`c:\windows\system32\drivers\ntfs.sys`, "ntfs.sys", "Microsoft Corporation", "10.0.22621.3672", "1", "1"},
		{`c:\windows\system32\drivers\tcpip.sys`, "tcpip.sys", "Microsoft Corporation", "10.0.22621.3737", "1", "1"},
		{`c:\users\amira\appdata\local\temp\rtcore64.sys`, "rtcore64.sys", "Micro-Star International", "4.6.2.15658", "1", "0"},
		{`c:\windows\temp\hidden.sys`, "hidden.sys", "", "1.0.0.0", "0", "0"},
	} {
		k := drv.add(d[0], at(15, 1))
		k.vals = []wValue{sz("DriverName", d[1]), sz("DriverCompany", d[2]), sz("DriverVersion", d[3]),
			dword("DriverSigned", uint32(d[4][0]-'0')), dword("DriverInBox", uint32(d[5][0]-'0')), dword("DriverIsKernelMode", 1),
			sz("DriverId", fmt.Sprintf("0000%040x", []byte(d[1] + "................................")[:20]))}
	}
	sc := r.add("InventoryApplicationShortcut", at(21, 0))
	for _, s := range []string{`c:\programdata\microsoft\windows\start menu\programs\google chrome.lnk`, `c:\users\amira\desktop\anydesk.lnk`} {
		k := sc.add(strings.ToLower(winBase(s)), at(13, 1))
		k.vals = []wValue{sz("ShortcutPath", s)}
	}
	r.add("InventoryDevicePnp", at(21, 0))
	r.add("InventoryDeviceContainer", at(21, 0))
	return buildHive(root, `\??\C:\Windows\AppCompat\Programs\Amcache.hve`)
}
