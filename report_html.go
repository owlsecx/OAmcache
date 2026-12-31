package main

import (
	"fmt"
	"html"
	"strings"
)

// HTML renders the report as one self-contained page.
func (r *Report) HTML() string {
	r.Finalize()
	e := func(s string) string { return html.EscapeString(stripANSI(s)) }
	var tiles [][3]string
	if r.Grade != "" {
		tiles = append(tiles, [3]string{"Grade", r.Grade, countsLine(r.Findings)})
	}
	for _, m := range r.Metrics {
		tiles = append(tiles, [3]string{m.Name, stripANSI(m.Value), m.Unit})
	}
	body := htmlTiles(tiles)
	if len(r.Findings) > 0 {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
		for _, f := range r.Findings {
			body += `<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), f.Severity) + " " + e(f.Title) + " — " + e(f.Subject) + "</summary>"
			for _, p := range [][2]string{{"", f.Description}, {"Evidence", f.Evidence}, {"Fix", f.Remediation},
				{"References", strings.Join(append(append([]string{}, f.ATTCK...), f.CWE, f.Reference), " ")}} {
				if strings.TrimSpace(p[1]) == "" {
					continue
				}
				if p[0] != "" {
					p[0] = "<b>" + p[0] + ":</b> "
				}
				body += "<p>" + p[0] + e(strings.TrimSpace(p[1])) + "</p>"
			}
			body += "</details>\n"
		}
	}
	if len(r.Rows) > 0 {
		var rows [][]string
		for _, row := range r.Rows {
			cells := make([]string, len(r.Headers))
			for i := range cells {
				if i < len(row) {
					cells[i] = e(row[i])
				}
			}
			rows = append(rows, cells)
		}
		body += "<h2>Details</h2>"
		if len(r.Findings) == 0 {
			body += htmlSearch("Filter the table…")
		}
		body += htmlTable(r.Headers, rows, true)
	}
	if r.Body != "" {
		body += "<h2>Output</h2><pre>" + e(r.Body) + "</pre>"
	}
	return htmlPage(appName, appVersion, appAuthor+" · "+appWebsite, r.Test,
		[][2]string{{"Target", stripANSI(r.Target)}, {"Time", r.Timestamp}}, body, stripANSI(strings.Join(r.Notes, " ")))
}

// SetLong is SetTable for tables that may be long: the screen shows the first
// lines, a saved report holds all of them.
func (r *Report) SetLong(headers []string, rows [][]string, onScreen int) {
	r.SetTable(headers, rows)
	if len(rows) > onScreen {
		r.colorRows = rows[:onScreen]
		r.Note(fmt.Sprintf("The screen shows %d of %s rows, a saved report all of them.", onScreen, groupDigits(int64(len(rows)))))
	}
}

// SetWide is SetLong with cells that are shortened on the screen only.
func (r *Report) SetWide(headers []string, rows [][]string, onScreen int, widths ...int) {
	r.SetLong(headers, rows, onScreen)
	short := make([][]string, 0, min(len(rows), onScreen))
	for _, row := range rows[:min(len(rows), onScreen)] {
		cells := append([]string(nil), row...)
		for i := range cells {
			if i < len(widths) && widths[i] > 0 {
				cells[i] = trunc(cells[i], widths[i])
			}
		}
		short = append(short, cells)
	}
	r.colorRows = short
}
