package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	if CFG.LocalTime {
		return t.Local().Format("2006-01-02 15:04:05")
	}
	return t.UTC().Format("2006-01-02 15:04:05") + "Z"
}

func le16(b []byte, o int) uint16 { return binary.LittleEndian.Uint16(b[o:]) }

func le32(b []byte, o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }

func le64(b []byte, o int) uint64 { return binary.LittleEndian.Uint64(b[o:]) }

func filetime(ft uint64) time.Time {
	if ft == 0 || ft < 116444736000000000 || ft > 2650467743990000000 {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-116444736000000000)*100).UTC()
}

func utf16le(b []byte) string {
	if len(b)%2 == 1 {
		b = b[:len(b)-1]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le16(b, i*2)
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	if i := indexU16(u, 0); i >= 0 {
		u = u[:i]
	}
	return string(utf16.Decode(u))
}

func indexU16(u []uint16, v uint16) int {
	for i, x := range u {
		if x == v {
			return i
		}
	}
	return -1
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func printable(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return '.'
		}
		return r
	}, string(b))
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// ═══════════════════════════════════════════════════════════════
// FORMATTING & STATS
// ═══════════════════════════════════════════════════════════════

func humanBytes(b float64) string {
	switch {
	case b >= 1<<40:
		return fmt.Sprintf("%.2f TiB", b/(1<<40))
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", b/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", b/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.2f KiB", b/(1<<10))
	default:
		return fmt.Sprintf("%.0f B", b)
	}
}

func groupDigits(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func msOf(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1e6 }

func fmtMs(ms float64) string {
	switch {
	case ms >= 1000:
		return fmt.Sprintf("%.2f s", ms/1000)
	case ms >= 100:
		return fmt.Sprintf("%.0f ms", ms)
	case ms > 0 && ms < 1:
		return fmt.Sprintf("%.1f µs", ms*1000)
	default:
		return fmt.Sprintf("%.2f ms", ms)
	}
}

func fmtDur(d time.Duration) string {
	if d < time.Second {
		return fmtMs(msOf(d))
	}
	if d < time.Minute {
		return fmt.Sprintf("%.2f s", d.Seconds())
	}
	d = d.Round(time.Second)
	h, m, s := int(d.Hours()), int(d.Minutes())%60, int(d.Seconds())%60
	if h >= 24 {
		return fmt.Sprintf("%dd %02dh %02dm", h/24, h%24, m)
	}
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
	}
	return fmt.Sprintf("%dm %02ds", m, s)
}

// fmtSecs formats a duration given in seconds compactly (e.g. 59.8s, 4.5m, 2.1h).
func fmtSecs(sec float64) string {
	switch {
	case sec >= 86400:
		return fmt.Sprintf("%.1fd", sec/86400)
	case sec >= 3600:
		return fmt.Sprintf("%.1fh", sec/3600)
	case sec >= 60:
		return fmt.Sprintf("%.1fm", sec/60)
	case sec >= 1:
		return fmt.Sprintf("%.1fs", sec)
	default:
		return fmt.Sprintf("%.0fms", sec*1000)
	}
}

type statSet struct {
	N                     int
	Min, Max, Mean, Stdev float64
	P10, P50, P90, P99    float64
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	pos := p / 100 * float64(len(sorted)-1)
	lo, hi := int(math.Floor(pos)), int(math.Ceil(pos))
	return sorted[lo] + (sorted[hi]-sorted[lo])*(pos-float64(lo))
}

func computeStats(v []float64) statSet {
	s := statSet{N: len(v)}
	if len(v) == 0 {
		return s
	}
	sorted := append([]float64(nil), v...)
	sort.Float64s(sorted)
	s.Min, s.Max = sorted[0], sorted[len(sorted)-1]
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	s.Mean = sum / float64(len(v))
	ss := 0.0
	for _, x := range v {
		ss += (x - s.Mean) * (x - s.Mean)
	}
	s.Stdev = math.Sqrt(ss / float64(len(v)))
	s.P10, s.P50 = percentile(sorted, 10), percentile(sorted, 50)
	s.P90, s.P99 = percentile(sorted, 90), percentile(sorted, 99)
	return s
}

func sparkline(v []float64, width int) string {
	if len(v) == 0 {
		return ""
	}
	if len(v) > width {
		out := make([]float64, width)
		for i := range out {
			a, b := i*len(v)/width, (i+1)*len(v)/width
			if b <= a {
				b = a + 1
			}
			s := 0.0
			for _, x := range v[a:b] {
				s += x
			}
			out[i] = s / float64(b-a)
		}
		v = out
	}
	bars := []rune("▁▂▃▄▅▆▇█")
	hi := 0.0
	for _, x := range v {
		hi = math.Max(hi, x)
	}
	var b strings.Builder
	for _, x := range v {
		i := 0
		if hi > 0 {
			i = int(x / hi * float64(len(bars)-1))
		}
		b.WriteRune(bars[max(0, min(i, len(bars)-1))])
	}
	return color(b.String(), cCyan)
}

func hbar(frac float64, width int, clr string) string {
	frac = math.Max(0, math.Min(1, frac))
	n := int(math.Round(frac * float64(width)))
	if frac > 0 && n == 0 {
		n = 1
	}
	return color(strings.Repeat("█", n), clr) + color(strings.Repeat("░", width-n), cDim)
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var f [256]int
	for _, b := range data {
		f[b]++
	}
	e := 0.0
	n := float64(len(data))
	for _, c := range f {
		if c > 0 {
			p := float64(c) / n
			e -= p * math.Log2(p)
		}
	}
	if e == 0 {
		return 0
	}
	return e
}

func entropyBar(ent float64) string {
	clr := cGreen
	if ent >= 7.2 {
		clr = cRed
	} else if ent >= 5.5 {
		clr = cYellow
	}
	return hbar(ent/8, 24, clr)
}

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	if !utf8.Valid(b) {
		n := 0
		for _, c := range b {
			if c >= 32 && c < 127 || c == '\n' || c == '\r' || c == '\t' {
				n++
			}
		}
		return float64(n) / float64(len(b))
	}
	total, ok := 0, 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 32 && r != 127 && !(r >= 0x80 && r < 0xA0)) {
			ok++
		}
	}
	return float64(ok) / float64(total)
}

func expandHome(p string) string {
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(homeDir, p[2:])
	}
	return p
}

// ═══════════════════════════════════════════════════════════════
// CONFIG & HISTORY
// ═══════════════════════════════════════════════════════════════

var (
	homeDir     = userHome()
	configFile  = filepath.Join(homeDir, "."+strings.ToLower(appName)+".json")
	historyFile = filepath.Join(homeDir, "."+strings.ToLower(appName)+"_history.json")
	CFG         = defaultConfig()
)

func userHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}
