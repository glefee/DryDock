// Package pdfreport writes a compliance report as a PDF document meant for
// an auditor: a summary, the failed rules, the waivers and every other rule.
package pdfreport

import (
	"bytes"
	"embed"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/signintech/gopdf"

	"drydock/internal/store"
)

//go:embed fonts/*.ttf
var fonts embed.FS

// Input is what the document shows besides the report itself.
type Input struct {
	Report  store.Report
	Machine store.Machine
	// Language is "fr" or "en".
	Language    string
	Location    *time.Location
	GeneratedAt time.Time
	GeneratedBy string
	Version     string
}

type rgb struct{ r, g, b uint8 }

// The colours of the day theme of the interface.
var (
	ink        = rgb{0x14, 0x20, 0x2b}
	ink2       = rgb{0x55, 0x61, 0x6c}
	ink3       = rgb{0x8a, 0x93, 0x9b}
	rule       = rgb{0xd8, 0xd6, 0xce}
	paperSunk  = rgb{0xee, 0xed, 0xe7}
	series     = rgb{0x1f, 0x5f, 0xae}
	track      = rgb{0xc9, 0xd9, 0xec}
	good       = rgb{0x0a, 0xac, 0x23}
	warning    = rgb{0xfb, 0xb3, 0x15}
	serious    = rgb{0xf1, 0x8a, 0x59}
	critical   = rgb{0xdc, 0x3c, 0x3d}
	deltaBad   = rgb{0xb3, 0x26, 0x1e}
	deltaGood  = rgb{0x00, 0x6c, 0x10}
	severities = []string{"high", "medium", "low", "info", "unknown"}
)

// Page geometry, in millimetres.
const (
	pageW, pageH = 210.0, 297.0
	left, right  = 18.0, 192.0
	top, bottom  = 16.0, 280.0
	width        = right - left
)

const (
	sans     = "sans"
	sansBold = "sans-bold"
	mono     = "mono"
)

// Render writes the PDF document of a report.
func Render(w io.Writer, in Input) error {
	if in.Location == nil {
		in.Location = time.UTC
	}
	if _, ok := texts[in.Language]; !ok {
		in.Language = "en"
	}
	// The first pass counts the pages, so that each footer can say how many.
	first, err := render(in, 0)
	if err != nil {
		return err
	}
	doc, err := render(in, first.GetNumberOfPages())
	if err != nil {
		return err
	}
	var b bytes.Buffer
	if _, err := doc.WriteTo(&b); err != nil {
		return fmt.Errorf("write pdf: %w", err)
	}
	_, err = w.Write(b.Bytes())
	return err
}

type writer struct {
	pdf   *gopdf.GoPdf
	in    Input
	t     text
	pages int
	y     float64
	err   error
}

func render(in Input, pages int) (*gopdf.GoPdf, error) {
	pdf := &gopdf.GoPdf{}
	pdf.Start(gopdf.Config{PageSize: *gopdf.PageSizeA4, Unit: gopdf.UnitMM})
	substitute := gopdf.TtfOption{OnGlyphNotFoundSubstitute: func(rune) rune { return '?' }}
	for family, file := range map[string]string{sans: "Archivo-Regular.ttf", sansBold: "Archivo-SemiBold.ttf", mono: "JetBrainsMono-Regular.ttf"} {
		data, err := fonts.ReadFile("fonts/" + file)
		if err != nil {
			return nil, err
		}
		if err := pdf.AddTTFFontDataWithOption(family, data, substitute); err != nil {
			return nil, fmt.Errorf("load font %s: %w", file, err)
		}
	}
	t := texts[in.Language]
	pdf.SetInfo(gopdf.PdfInfo{
		Title:        fmt.Sprintf(t.docTitle, in.Report.MachineName),
		Author:       "Drydock",
		Subject:      in.Report.BaselineName + " — " + in.Report.ProfileTitle,
		Creator:      strings.TrimSpace("Drydock " + in.Version),
		Producer:     "Drydock",
		CreationDate: in.GeneratedAt,
	})
	w := &writer{pdf: pdf, in: in, t: t, pages: pages}
	w.summary()
	w.failures()
	w.waivers()
	w.others()
	return pdf, w.err
}

// clean keeps text printable: report fields come from a machine.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
}

func (w *writer) check(err error) {
	if err != nil && w.err == nil {
		w.err = err
	}
}

func (w *writer) font(family string, size float64, c rgb) {
	w.check(w.pdf.SetFont(family, "", size))
	w.pdf.SetTextColor(c.r, c.g, c.b)
}

// at writes one line of text, aligned on x according to align.
func (w *writer) at(x, y, cellW float64, s string, align int) {
	w.pdf.SetXY(x, y)
	w.check(w.pdf.CellWithOption(&gopdf.Rect{W: cellW, H: 0}, clean(s), gopdf.CellOption{Align: align | gopdf.Top}))
}

// lines wraps text to a width.
func (w *writer) lines(s string, cellW float64) []string {
	s = clean(s)
	if s == "" {
		return []string{""}
	}
	out, err := w.pdf.SplitTextWithWordWrap(s, cellW)
	if err != nil {
		return []string{s}
	}
	return out
}

func (w *writer) hline(y float64, c rgb, thickness float64) {
	w.pdf.SetStrokeColor(c.r, c.g, c.b)
	w.pdf.SetLineWidth(thickness)
	w.pdf.Line(left, y, right, y)
}

func (w *writer) fill(x, y, cellW, h float64, c rgb) {
	w.pdf.SetFillColor(c.r, c.g, c.b)
	w.pdf.RectFromUpperLeftWithStyle(x, y, cellW, h, "F")
}

// mark draws the shape of a status, as the interface does: a square for
// good, a circle, a triangle, then a diamond for critical.
func (w *writer) mark(x, y float64, level rgb) {
	const s = 2.6
	w.pdf.SetFillColor(level.r, level.g, level.b)
	w.pdf.SetStrokeColor(level.r, level.g, level.b)
	w.pdf.SetLineWidth(0.1)
	switch level {
	case critical:
		w.pdf.Polygon([]gopdf.Point{{X: x + s/2, Y: y}, {X: x + s, Y: y + s/2}, {X: x + s/2, Y: y + s}, {X: x, Y: y + s/2}}, "F")
	case serious:
		w.pdf.Polygon([]gopdf.Point{{X: x + s/2, Y: y}, {X: x + s, Y: y + s}, {X: x, Y: y + s}}, "F")
	case warning:
		w.pdf.Polygon(circle(x+s/2, y+s/2, s/2), "F")
	default:
		w.pdf.RectFromUpperLeftWithStyle(x, y, s, s, "F")
	}
}

func circle(cx, cy, r float64) []gopdf.Point {
	// A polygon close enough to a circle at this size.
	var points []gopdf.Point
	for i := range 16 {
		a := float64(i) * 2 * math.Pi / 16
		points = append(points, gopdf.Point{X: cx + r*math.Cos(a), Y: cy + r*math.Sin(a)})
	}
	return points
}

func severityLevel(severity string) rgb {
	switch severity {
	case "high":
		return critical
	case "medium":
		return serious
	case "info":
		return good
	default:
		return warning
	}
}

// page starts a new page with its header and footer.
func (w *writer) page() {
	w.pdf.AddPage()
	n := w.pdf.GetNumberOfPages()
	w.font(mono, 7.5, ink)
	w.at(left, top, 60, "DRYDOCK", gopdf.Left)
	w.font(sans, 8, ink2)
	w.at(left, top, width, w.t.kind+" · "+w.in.Report.MachineName, gopdf.Right)
	w.hline(top+5, ink, 0.6)

	w.font(mono, 6.5, ink3)
	w.at(left, bottom+6, width, fmt.Sprintf(w.t.footer, w.in.Report.ID), gopdf.Left)
	pages := fmt.Sprintf(w.t.page, n)
	if w.pages > 0 {
		pages = fmt.Sprintf(w.t.pageOf, n, w.pages)
	}
	w.at(left, bottom+6, width, pages, gopdf.Right)
	w.hline(bottom+4, rule, 0.2)
	w.y = top + 11
}

// room starts a new page when h millimetres do not fit, and tells whether it did.
func (w *writer) room(h float64) bool {
	if w.pdf.GetNumberOfPages() == 0 || w.y+h > bottom {
		w.page()
		return true
	}
	return false
}

// heading opens a section: a reference box and a title as a question.
func (w *writer) heading(ref, title, sub string) {
	w.room(30)
	w.y += 4
	w.pdf.SetStrokeColor(rule.r, rule.g, rule.b)
	w.pdf.SetLineWidth(0.25)
	w.pdf.RectFromUpperLeftWithStyle(left, w.y, 8, 5, "D")
	w.font(mono, 7, ink3)
	w.at(left, w.y+1.1, 8, ref, gopdf.Center)
	w.font(sansBold, 12.5, ink)
	w.at(left+11, w.y, width-11, title, gopdf.Left)
	if sub != "" {
		w.font(sans, 8.5, ink2)
		w.at(left+11, w.y+6, width-11, sub, gopdf.Left)
		w.y += 5
	}
	w.y += 10
}

func (w *writer) date(t time.Time) string {
	t = t.In(w.in.Location)
	if w.in.Language == "fr" {
		months := []string{"janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."}
		return fmt.Sprintf("%d %s %d, %s (%s)", t.Day(), months[t.Month()-1], t.Year(), t.Format("15:04"), w.in.Location)
	}
	return fmt.Sprintf("%s (%s)", t.Format("2 Jan 2006, 15:04"), w.in.Location)
}

func (w *writer) day(t time.Time) string {
	t = t.In(w.in.Location)
	if w.in.Language == "fr" {
		return t.Format("02/01/2006")
	}
	return t.Format("2 Jan 2006")
}

func (w *writer) percent(v float64) string {
	s := fmt.Sprintf("%.1f", v)
	if w.in.Language == "fr" {
		return strings.Replace(s, ".", ",", 1) + " %"
	}
	return s + "%"
}

func (w *writer) summary() {
	r, m, t := w.in.Report, w.in.Machine, w.t
	w.page()
	w.font(sans, 9, ink2)
	w.at(left, w.y, width, t.kind, gopdf.Left)
	w.font(sansBold, 24, ink)
	w.at(left, w.y+5, width, r.MachineName, gopdf.Left)
	w.font(sans, 10, ink2)
	w.at(left, w.y+15, width, r.BaselineName+" · "+r.ProfileTitle, gopdf.Left)
	w.y += 25

	system := strings.TrimSpace(m.OSName + " " + m.OSVersion)
	if m.Kernel != "" {
		system += " · " + m.Kernel
	}
	groups := make([]string, 0, len(m.Groups))
	for _, g := range m.Groups {
		groups = append(groups, g.Name)
	}
	facts := [][2]string{
		{t.machine, machine(r.MachineName, m)},
		{t.system, orDash(system)},
		{t.groups, orDash(strings.Join(groups, ", "))},
		{t.baseline, r.BaselineName},
		{t.profile, r.ProfileTitle + "  ·  " + r.ProfileID},
		{t.evaluated, w.date(r.FinishedAt)},
		{t.generated, fmt.Sprintf(t.by, w.date(w.in.GeneratedAt), w.in.GeneratedBy)},
	}
	w.hline(w.y, rule, 0.2)
	for _, f := range facts {
		w.font(sans, 7, ink3)
		w.at(left, w.y+2.4, 38, strings.ToUpper(f[0]), gopdf.Left)
		value := w.lines(f[1], width-40)
		w.font(sans, 9, ink)
		for i, line := range value {
			w.at(left+40, w.y+2+float64(i)*4.4, width-40, line, gopdf.Left)
		}
		w.y += 3.6 + float64(len(value))*4.4
		w.hline(w.y, rule, 0.2)
	}
	w.y += 8

	// The score, with its gauge, and the verdict beside it.
	w.font(sansBold, 34, ink)
	w.at(left, w.y, 70, w.percent(r.Score), gopdf.Left)
	w.fill(left, w.y+15, 62, 2.2, track)
	w.fill(left, w.y+15, 62*min(max(r.Score, 0), 100)/100, 2.2, series)
	w.font(sansBold, 11, ink)
	w.at(left+75, w.y+1, width-75, t.verdict(r.Failed, len(r.Rules)), gopdf.Left)
	line := w.y + 7.5
	for _, s := range severities {
		n := 0
		for _, rr := range r.Rules {
			if rr.Result == "fail" && rr.Waiver == nil && rr.Severity == s {
				n++
			}
		}
		if n == 0 {
			continue
		}
		w.mark(left+75, line+0.6, severityLevel(s))
		w.font(sans, 9, ink)
		w.at(left+79.5, line, width-80, fmt.Sprintf(t.failedBy, n, t.severity[s]), gopdf.Left)
		line += 5
	}
	w.y = max(w.y+22, line+3)

	counts := [][2]string{{t.passed, fmt.Sprint(r.Passed)}, {t.failed, fmt.Sprint(r.Failed)}, {t.waived, fmt.Sprint(r.Waived)}, {t.other, fmt.Sprint(r.Other)}}
	w.fill(left, w.y, width, 16, paperSunk)
	for i, c := range counts {
		x := left + 5 + float64(i)*width/4
		w.font(sans, 7, ink3)
		w.at(x, w.y+3, 40, strings.ToUpper(c[0]), gopdf.Left)
		w.font(sansBold, 14, ink)
		w.at(x, w.y+7.5, 40, c[1], gopdf.Left)
	}
	w.y += 21

	if r.PreviousID != nil {
		colour := deltaGood
		if r.Regressions > 0 {
			colour = deltaBad
		}
		w.font(sans, 9, colour)
		w.at(left, w.y, width, t.drift(r.Regressions, r.Fixed), gopdf.Left)
		w.y += 6
	}
	w.font(sans, 8, ink2)
	note := t.scoreHint
	if r.Waived > 0 {
		note += " " + fmt.Sprintf(t.rawScore, w.percent(r.RawScore))
	}
	for _, l := range w.lines(note, width) {
		w.at(left, w.y, width, l, gopdf.Left)
		w.y += 4
	}
}

// column is a column of a table.
type column struct {
	title string
	w     float64
}

type cell struct {
	text  string
	font  string
	size  float64
	color rgb
	// sub is a second, smaller line under the text, such as a rule ID.
	sub  string
	mark *rgb
}

func (w *writer) tableHead(cols []column) {
	x := left
	w.font(sans, 7, ink3)
	for _, c := range cols {
		w.at(x, w.y, c.w-2, strings.ToUpper(c.title), gopdf.Left)
		x += c.w
	}
	w.y += 4.5
	w.hline(w.y, ink, 0.4)
}

func (w *writer) table(cols []column, rows [][]cell) {
	w.tableHead(cols)
	for _, row := range rows {
		type wrapped struct{ main, sub []string }
		parts := make([]wrapped, len(row))
		h := 0.0
		for i, c := range row {
			textW := cols[i].w - 2
			if c.mark != nil {
				textW -= 4.5
			}
			w.font(c.font, c.size, c.color)
			parts[i].main = w.lines(c.text, textW)
			if c.sub != "" {
				w.font(mono, 6.5, ink3)
				parts[i].sub = w.lines(c.sub, textW)
			}
			h = max(h, float64(len(parts[i].main))*c.size*0.42+float64(len(parts[i].sub))*3.1)
		}
		h += 4
		if w.room(h) {
			w.tableHead(cols)
		}
		x := left
		for i, c := range row {
			tx := x
			if c.mark != nil {
				w.mark(x, w.y+2.3, *c.mark)
				tx += 4.5
			}
			y := w.y + 2
			w.font(c.font, c.size, c.color)
			for _, l := range parts[i].main {
				w.at(tx, y, cols[i].w-2, l, gopdf.Left)
				y += c.size * 0.42
			}
			w.font(mono, 6.5, ink3)
			for _, l := range parts[i].sub {
				w.at(tx, y+0.4, cols[i].w-2, l, gopdf.Left)
				y += 3.1
			}
			x += cols[i].w
		}
		w.y += h
		w.hline(w.y, rule, 0.2)
	}
	w.y += 4
}

func bySeverity(rules []store.RuleResult) []store.RuleResult {
	out := slices.Clone(rules)
	slices.SortStableFunc(out, func(a, b store.RuleResult) int {
		return slices.Index(severities, a.Severity) - slices.Index(severities, b.Severity)
	})
	return out
}

func (w *writer) severityCell(s string) cell {
	level := severityLevel(s)
	return cell{text: w.t.severity[s], font: sans, size: 8.5, color: ink, mark: &level}
}

func (w *writer) failures() {
	var failed []store.RuleResult
	for _, r := range w.in.Report.Rules {
		if r.Result == "fail" && r.Waiver == nil {
			failed = append(failed, r)
		}
	}
	w.heading("B1", w.t.failuresTitle, w.t.count(len(failed)))
	if len(failed) == 0 {
		w.font(sans, 9, ink2)
		w.at(left, w.y, width, w.t.noFailure, gopdf.Left)
		w.y += 8
		return
	}
	cols := []column{{w.t.severityTitle, 30}, {w.t.rule, width - 58}, {w.t.change, 28}}
	rows := make([][]cell, 0, len(failed))
	for _, r := range bySeverity(failed) {
		change := cell{font: sans, size: 8.5, color: deltaBad}
		if r.Previous == "pass" || r.Previous == "fixed" {
			change.text = w.t.regression
		}
		rows = append(rows, []cell{w.severityCell(r.Severity), {text: r.Title, sub: r.RuleID, font: sans, size: 9, color: ink}, change})
	}
	w.table(cols, rows)
}

func (w *writer) waivers() {
	var waived []store.RuleResult
	for _, r := range w.in.Report.Rules {
		if r.Waiver != nil {
			waived = append(waived, r)
		}
	}
	if len(waived) == 0 {
		return
	}
	w.heading("B2", w.t.waiversTitle, w.t.count(len(waived)))
	cols := []column{{w.t.rule, 70}, {w.t.justification, width - 70 - 50}, {w.t.approvedBy, 30}, {w.t.expires, 20}}
	rows := make([][]cell, 0, len(waived))
	for _, r := range bySeverity(waived) {
		rows = append(rows, []cell{
			{text: r.Title, sub: r.RuleID, font: sans, size: 8.5, color: ink},
			{text: r.Waiver.Justification, font: sans, size: 8.5, color: ink},
			{text: r.Waiver.ApprovedBy, font: sans, size: 8, color: ink2},
			{text: w.day(r.Waiver.ExpiresAt), font: mono, size: 7.5, color: ink},
		})
	}
	w.table(cols, rows)
}

func (w *writer) others() {
	var rest []store.RuleResult
	for _, r := range w.in.Report.Rules {
		if r.Result != "fail" && r.Waiver == nil {
			rest = append(rest, r)
		}
	}
	if len(rest) == 0 {
		return
	}
	w.heading("B3", w.t.othersTitle, w.t.count(len(rest)))
	cols := []column{{w.t.outcome, 30}, {w.t.rule, width - 60}, {w.t.severityTitle, 30}}
	rows := make([][]cell, 0, len(rest))
	for _, r := range rest {
		outcome := w.t.outcomes[r.Result]
		if outcome == "" {
			outcome = r.Result
		}
		level := warning
		if r.Result == "pass" || r.Result == "fixed" {
			level = good
		}
		rows = append(rows, []cell{
			{text: outcome, font: sans, size: 8.5, color: ink, mark: &level},
			{text: r.Title, sub: r.RuleID, font: sans, size: 8.5, color: ink},
			{text: w.t.severity[r.Severity], font: sans, size: 8, color: ink2},
		})
	}
	w.table(cols, rows)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func machine(name string, m store.Machine) string {
	if m.Address == "" {
		return name
	}
	return fmt.Sprintf("%s (%s:%d)", name, m.Address, m.Port)
}
