package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// TRIAGE
// ═══════════════════════════════════════════════════════════════

var systemBinaries = map[string][]string{
	"svchost.exe": {`\windows\system32\`, `\windows\syswow64\`}, "lsass.exe": {`\windows\system32\`},
	"csrss.exe": {`\windows\system32\`}, "services.exe": {`\windows\system32\`}, "winlogon.exe": {`\windows\system32\`},
	"smss.exe": {`\windows\system32\`}, "wininit.exe": {`\windows\system32\`}, "explorer.exe": {`\windows\explorer.exe`, `\windows\syswow64\`},
	"rundll32.exe": {`\windows\system32\`, `\windows\syswow64\`}, "conhost.exe": {`\windows\system32\`},
	"taskhostw.exe": {`\windows\system32\`}, "dllhost.exe": {`\windows\system32\`, `\windows\syswow64\`},
	"spoolsv.exe": {`\windows\system32\`}, "lsm.exe": {`\windows\system32\`}, "taskmgr.exe": {`\windows\system32\`, `\windows\syswow64\`},
	"cmd.exe": {`\windows\system32\`, `\windows\syswow64\`}, "powershell.exe": {`\windows\system32\windowspowershell\v1.0\`, `\windows\syswow64\windowspowershell\v1.0\`},
	"regsvr32.exe": {`\windows\system32\`, `\windows\syswow64\`}, "msiexec.exe": {`\windows\system32\`, `\windows\syswow64\`},
	"wmiprvse.exe": {`\windows\system32\wbem\`, `\windows\syswow64\wbem\`}, "searchindexer.exe": {`\windows\system32\`},
}

type toolSig struct {
	sev, label, attck string
}

var toolNames = map[string]toolSig{
	"mimikatz":            {SevCritical, "credential dumper (Mimikatz)", "T1003.001"},
	"mimilib":             {SevCritical, "Mimikatz component", "T1003.001"},
	"procdump":            {SevHigh, "process dumper (often used on LSASS)", "T1003.001"},
	"pwdump":              {SevCritical, "password hash dumper", "T1003.002"},
	"gsecdump":            {SevCritical, "credential dumper", "T1003"},
	"wce":                 {SevHigh, "Windows Credential Editor", "T1550.002"},
	"lazagne":             {SevCritical, "password recovery / stealer", "T1555"},
	"rubeus":              {SevCritical, "Kerberos abuse tool", "T1558"},
	"kerbrute":            {SevHigh, "Kerberos brute-force tool", "T1110"},
	"sharphound":          {SevHigh, "BloodHound AD collector", "T1087.002"},
	"bloodhound":          {SevHigh, "AD attack-path mapper", "T1087.002"},
	"adfind":              {SevHigh, "AD enumeration tool", "T1087.002"},
	"seatbelt":            {SevHigh, "host survey tool", "T1082"},
	"winpeas":             {SevHigh, "privilege-escalation scanner", "T1082"},
	"psexec":              {SevHigh, "remote execution (PsExec)", "T1569.002"},
	"psexesvc":            {SevHigh, "PsExec service binary", "T1569.002"},
	"paexec":              {SevHigh, "remote execution (PAExec)", "T1569.002"},
	"wmiexec":             {SevHigh, "remote execution (Impacket)", "T1047"},
	"nc":                  {SevHigh, "netcat", "T1095"},
	"nc64":                {SevHigh, "netcat", "T1095"},
	"ncat":                {SevHigh, "netcat", "T1095"},
	"plink":               {SevMedium, "SSH tunnelling client", "T1572"},
	"chisel":              {SevHigh, "tunnelling tool", "T1572"},
	"ngrok":               {SevHigh, "tunnelling service client", "T1572"},
	"rclone":              {SevHigh, "cloud sync tool (common for exfiltration)", "T1567.002"},
	"megasync":            {SevMedium, "MEGA sync client (exfiltration risk)", "T1567.002"},
	"advanced_ip_scanner": {SevMedium, "network scanner", "T1046"},
	"netscan":             {SevMedium, "network scanner", "T1046"},
	"nmap":                {SevMedium, "network scanner", "T1046"},
	"anydesk":             {SevMedium, "remote-access tool", "T1219"},
	"teamviewer":          {SevLow, "remote-access tool", "T1219"},
	"screenconnect":       {SevMedium, "remote-access tool", "T1219"},
	"atera":               {SevMedium, "RMM agent", "T1219"},
	"splashtop":           {SevLow, "remote-access tool", "T1219"},
	"cobaltstrike":        {SevCritical, "Cobalt Strike", "T1071"},
	"beacon":              {SevHigh, "possible C2 beacon", "T1071"},
	"sliver":              {SevHigh, "Sliver C2", "T1071"},
	"processhacker":       {SevMedium, "process tool (used to kill EDR)", "T1562.001"},
	"pchunter":            {SevHigh, "anti-rootkit tool (used to kill EDR)", "T1562.001"},
	"gmer":                {SevMedium, "anti-rootkit tool", "T1562.001"},
	"defendercontrol":     {SevHigh, "disables Microsoft Defender", "T1562.001"},
	"7za":                 {SevLow, "archiver (staging)", "T1560.001"},
	"winscp":              {SevLow, "file transfer client", "T1048"},
}

// knownVulnerableDrivers lists drivers abused for BYOVD (loldrivers.io subset).
var knownVulnerableDrivers = map[string]string{
	"rtcore64.sys": "MSI Afterburner RTCore64 (CVE-2019-16098)", "rtcore32.sys": "MSI RTCore32",
	"dbutil_2_3.sys": "Dell DBUtil (CVE-2021-21551)", "gdrv.sys": "Gigabyte gdrv (CVE-2018-19320)",
	"aswarpot.sys": "Avast anti-rootkit (abused by AvosLocker)", "mhyprot2.sys": "Genshin anti-cheat (abused by ransomware)",
	"iqvw64e.sys": "Intel Network Adapter Diagnostic (CVE-2015-2291)", "kprocesshacker.sys": "Process Hacker kernel driver",
	"procexp152.sys": "Process Explorer driver (abused to kill EDR)", "zamguard64.sys": "Zemana AntiMalware (abused by Terminator)",
	"truesight.sys": "RogueKiller TrueSight (abused to kill EDR)", "asrdrv106.sys": "ASRock driver", "atillk64.sys": "ATI diagnostic driver",
	"winring0x64.sys": "WinRing0 (CVE-2020-14979)", "speedfan.sys": "SpeedFan driver", "ene.sys": "ENE driver (CVE-2020-12446)",
	"capcom.sys": "Capcom anti-cheat (arbitrary kernel code)", "cpuz141.sys": "CPU-Z driver (CVE-2017-15303)",
}

var suspiciousDirs = []struct {
	frag, label, sev string
	except           []string
}{
	{`\appdata\local\temp\`, "user Temp folder", SevMedium, nil},
	{`\windows\temp\`, "Windows Temp folder", SevMedium, nil},
	{`\downloads\`, "Downloads folder", SevLow, nil},
	{`$recycle.bin`, "Recycle Bin", SevHigh, nil},
	{`\users\public\`, "Public profile", SevMedium, nil},
	{`\perflogs\`, "PerfLogs folder", SevHigh, nil},
	{`\appdata\roaming\`, "AppData\\Roaming", SevLow, []string{`\appdata\roaming\microsoft\teams\`, `\appdata\roaming\zoom\`}},
	{`\programdata\`, "ProgramData", SevLow, []string{`\programdata\microsoft\`, `\programdata\package cache\`, `\programdata\chocolatey\`}},
	{`\windows\tasks\`, "Windows\\Tasks", SevHigh, nil},
	{`\windows\debug\`, "Windows\\Debug", SevHigh, nil},
	{`:\intel\`, "Intel folder (common drop dir)", SevLow, nil},
}

var driveRe = regexp.MustCompile(`^(\\\\[?.]\\)?([a-z]:|\\device\\harddiskvolume\d+|%systemdrive%)?$`)

// inWindows tells whether the folder is the one of the system itself: nothing
// but a drive may stand before it (c:\\users\\x\\windows\\system32 is a trick).
func inWindows(p, frag string) bool {
	i := strings.Index(p, frag)
	return i >= 0 && driveRe.MatchString(p[:i])
}

// normPath lower-cases a Windows path and uses backslashes (driver keys use "/").
func normPath(p string) string { return strings.ToLower(strings.ReplaceAll(p, "/", `\`)) }

func containsAny(s string, frags []string) bool {
	for _, f := range frags {
		if strings.Contains(s, f) {
			return true
		}
	}
	return false
}

var doubleExtRe = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rar|mp4|mp3)\.(exe|scr|com|bat|cmd|pif|js|vbs|hta)$`)

func stem(name string) string {
	n := strings.TrimSuffix(strings.ToLower(name), ".mui") // CMD.EXE.MUI is the language file's name in Windows' own programs
	return strings.TrimSuffix(n, filepath.Ext(n))
}

func addFlag(f *amFile, fl string) {
	for _, x := range f.Flags {
		if x == fl {
			return
		}
	}
	f.Flags = append(f.Flags, fl)
}

// triage inspects every artifact and adds findings to the report.
func triage(d *amData, r *Report, iocs map[string]string) {
	now := time.Now().UTC()
	byHash := map[string][]*amFile{}
	for _, f := range d.Files {
		p := strings.ToLower(f.Path)
		name := strings.ToLower(f.Name)
		subject := f.Path
		if subject == "" {
			subject = f.Name
		}
		ev := fmt.Sprintf("path=%s sha1=%s last-write=%s", f.Path, f.SHA1, fmtTime(f.KeyTime))
		if f.SHA1 != "" {
			byHash[f.SHA1] = append(byHash[f.SHA1], f)
		}
		if desc, ok := iocs[f.SHA1]; ok && f.SHA1 != "" {
			addFlag(f, "IOC")
			r.AddFinding(Finding{ID: "AMC-IOC", Severity: SevCritical, Title: "Known-bad hash executed: " + f.Name, Subject: subject,
				Description: "SHA-1 matches the IOC list" + map[bool]string{true: " (" + desc + ")", false: ""}[desc != ""] + ".",
				Evidence:    ev, ATTCK: []string{"T1204"}, Remediation: "Isolate the host and investigate execution context (Prefetch, EVTX 4688, MFT)."})
		}
		if paths, ok := systemBinaries[name]; ok && p != "" {
			legit := inWindows(p, `\windows\winsxs\`) || inWindows(p, `\windows\servicing\`)
			for _, frag := range paths {
				if inWindows(p, frag) {
					legit = true
				}
			}
			if !legit {
				addFlag(f, "MASQ")
				r.AddFinding(Finding{ID: "AMC-MASQ", Severity: SevHigh, Title: "System binary name outside its normal folder: " + f.Name,
					Subject: subject, Description: "Windows " + f.Name + " normally lives in " + strings.Join(paths, " or ") + ".",
					Evidence: ev, ATTCK: []string{"T1036.005"}, Remediation: "Hash the file and compare with the genuine Microsoft binary."})
			}
		}
		if f.OrigName != "" && !strings.Contains(f.OrigName, "@@") && stem(f.OrigName) != stem(f.Name) {
			addFlag(f, "RENAMED")
			_, origIsTool := toolNames[stem(f.OrigName)]
			_, nameIsSystem := systemBinaries[name]
			// installers and vendor tools are renamed all the time; only report meaningful cases
			sev := ""
			switch {
			case origIsTool:
				sev = SevCritical
			case nameIsSystem:
				sev = SevHigh
			case f.Publisher == "" && containsAny(p, []string{`\temp\`, `\downloads\`, `\users\public\`, `\perflogs\`, `$recycle.bin`}):
				sev = SevLow
			}
			if sev != "" {
				r.AddFinding(Finding{ID: "AMC-RENAME", Severity: sev, Title: fmt.Sprintf("Renamed binary: %s was built as %s", f.Name, f.OrigName),
					Subject: subject, Description: "The PE OriginalFileName differs from the name on disk — common when attackers rename tools.",
					Evidence: ev, ATTCK: []string{"T1036.003"}})
			}
		}
		for _, n := range []string{stem(f.Name), stem(f.OrigName)} {
			if sig, ok := toolNames[n]; ok && n != "" {
				addFlag(f, "TOOL")
				r.AddFinding(Finding{ID: "AMC-TOOL", Severity: sig.sev, Title: "Known tool executed: " + f.Name + " — " + sig.label,
					Subject: subject, Evidence: ev, ATTCK: []string{sig.attck},
					Remediation: "Confirm whether this tool was authorised; check who ran it and when."})
				break
			}
		}
		if doubleExtRe.MatchString(name) {
			addFlag(f, "DBLEXT")
			r.AddFinding(Finding{ID: "AMC-DBLEXT", Severity: SevHigh, Title: "Double extension: " + f.Name, Subject: subject,
				Description: "A document-looking name that is really an executable — typical phishing lure.",
				Evidence:    ev, ATTCK: []string{"T1036.007", "T1204.002"}})
		}
		for _, sd := range suspiciousDirs {
			if strings.Contains(p, sd.frag) && !containsAny(p, sd.except) {
				addFlag(f, "PATH")
				sev := sd.sev
				switch {
				case f.Publisher == "" && sev == SevLow:
					sev = SevMedium
				case f.Publisher != "" && sev == SevMedium:
					sev = SevLow
				}
				if f.IsOS {
					break
				}
				r.AddFinding(Finding{ID: "AMC-PATH", Severity: sev, Title: "Executed from " + sd.label + ": " + f.Name, Subject: subject,
					Evidence: ev, ATTCK: []string{"T1204.002"}})
				break
			}
		}
		device := strings.HasPrefix(p, `\\?\`) && !strings.HasPrefix(p, `\\?\unc\`) || strings.HasPrefix(p, `\\.\`)
		if strings.HasPrefix(p, `\\`) && !device {
			addFlag(f, "UNC")
			r.AddFinding(Finding{ID: "AMC-UNC", Severity: SevMedium, Title: "Executed from a network share: " + f.Name, Subject: subject,
				Evidence: ev, ATTCK: []string{"T1021.002"}})
		} else if len(p) > 2 && p[1] == ':' && p[0] != 'c' {
			addFlag(f, "DRIVE")
			r.AddFinding(Finding{ID: "AMC-DRIVE", Severity: SevLow, Title: fmt.Sprintf("Executed from drive %s: %s", strings.ToUpper(p[:2]), f.Name),
				Subject: subject, Description: "Non-system drive — possibly removable media.", Evidence: ev, ATTCK: []string{"T1091"}})
		}
		// Microsoft's reproducible builds store a hash, not a date, in the PE TimeDateStamp
		microsoft := strings.Contains(strings.ToLower(f.Publisher), "microsoft") || f.IsOS ||
			strings.Contains(p, `\windows\`) || strings.Contains(p, `\windowsapps\`)
		if !f.LinkTime.IsZero() && f.LinkTime.After(now.Add(48*time.Hour)) && !microsoft {
			addFlag(f, "FUTURE")
			r.AddFinding(Finding{ID: "AMC-TSTOMP", Severity: SevLow, Title: "PE link date in the future: " + f.Name, Subject: subject,
				Evidence: "LinkDate=" + f.LinkDate, ATTCK: []string{"T1070.006"}, Description: "Compile timestamps can be forged."})
		}
		if f.Publisher == "" && !f.IsOS && strings.HasSuffix(name, ".exe") {
			addFlag(f, "NOPUB")
		}
	}
	hashes := make([]string, 0, len(byHash))
	for h := range byHash {
		hashes = append(hashes, h)
	}
	sort.Strings(hashes)
	for _, h := range hashes {
		list := byHash[h]
		names := map[string]bool{}
		for _, f := range list {
			names[strings.ToLower(f.Name)] = true
		}
		if len(names) > 1 {
			var ns []string
			for n := range names {
				ns = append(ns, n)
			}
			sort.Strings(ns)
			r.AddFinding(Finding{ID: "AMC-SAMEHASH", Severity: SevLow, Title: "Same binary under different names: " + strings.Join(ns, ", "),
				Subject: h, ATTCK: []string{"T1036.003"}, Evidence: "sha1=" + h})
		}
	}
	for _, dr := range d.Drivers {
		name := strings.ToLower(dr.Name)
		ev := fmt.Sprintf("path=%s company=%s sha1=%s", dr.Path, dr.Company, dr.SHA1)
		if desc, ok := knownVulnerableDrivers[name]; ok {
			dr.Flags = append(dr.Flags, "BYOVD")
			r.AddFinding(Finding{ID: "AMC-BYOVD", Severity: SevCritical, Title: "Known vulnerable driver: " + dr.Name, Subject: dr.Path,
				Description: desc + " — used in Bring-Your-Own-Vulnerable-Driver attacks to disable security tools.",
				Evidence:    ev, ATTCK: []string{"T1068", "T1562.001"}, Reference: "https://www.loldrivers.io",
				Remediation: "Block the driver with the Microsoft vulnerable driver blocklist / WDAC."})
		}
		if dr.Signed == "0" {
			dr.Flags = append(dr.Flags, "UNSIGNED")
			r.AddFinding(Finding{ID: "AMC-DRVSIGN", Severity: SevHigh, Title: "Unsigned driver: " + dr.Name, Subject: dr.Path,
				Evidence: ev, ATTCK: []string{"T1014", "T1543.003"}, Remediation: "Check how test-signing or DSE was bypassed on this host."})
		}
		if containsAny(dr.Path, []string{`\users\`, `\temp\`, `\downloads\`, `\perflogs\`, `$recycle.bin`}) ||
			(strings.Contains(dr.Path, `\programdata\`) && !strings.Contains(dr.Path, `\programdata\microsoft\`)) {
			dr.Flags = append(dr.Flags, "PATH")
			r.AddFinding(Finding{ID: "AMC-DRVPATH", Severity: SevMedium, Title: "Driver loaded from an unusual folder: " + dr.Name,
				Subject: dr.Path, Evidence: ev, ATTCK: []string{"T1543.003"}})
		}
	}
}

func loadIOCs(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	re := regexp.MustCompile(`(?i)\b[0-9a-f]{40}\b`)
	for sc.Scan() {
		line := sc.Text()
		if h := re.FindString(line); h != "" {
			desc := strings.TrimSpace(strings.Replace(line, h, "", 1))
			out[strings.ToLower(h)] = strings.Trim(desc, " ,;#\t")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no SHA-1 hashes found in the IOC file")
	}
	return out, sc.Err()
}

func flagStr(fl []string) string {
	if len(fl) == 0 {
		return ""
	}
	return color(strings.Join(fl, ","), cOrange+cBold)
}
