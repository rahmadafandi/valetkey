package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

// maxRows is the most rows one google_sheets_rows call inserts or deletes.
const maxRows = 1000

// maxStructure is the most raw structure google_structure_read hands on; more than this floods the caller.
const maxStructure = 256 << 10

// closed are the batchUpdate requests no token sends, by a word in their name: they read or link another file or
// source, or change who may edit, and a file's scope covers none of that.
var closed = []string{"SheetsChart", "DataSource", "ProtectedRange"}

// editor is where a file's own API lives: its base and the name it gives its files.
func (g *Google) editor(tool string, m meta) (string, error) {
	switch m.MimeType {
	case mimeDoc:
		return g.DocsBase + "/documents/" + url.PathEscape(m.ID), nil
	case mimeSheet:
		return g.SheetsBase + "/spreadsheets/" + url.PathEscape(m.ID), nil
	case mimeSlides:
		return g.SlidesBase + "/presentations/" + url.PathEscape(m.ID), nil
	}
	return "", fmt.Errorf("%s: %s is a %s, not a Google Doc, Sheet or Slides presentation", tool, m.Name, kindOf(m.MimeType))
}

func (g *Google) structureRead(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_structure_read"
	var a struct{ File, Fields string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, "")
	if err != nil {
		return "", err
	}
	base, err := g.editor(tool, m)
	if err != nil {
		return "", err
	}
	q := url.Values{}
	if m.MimeType == mimeDoc {
		q.Set("includeTabsContent", "true")
	}
	if a.Fields != "" {
		q.Set("fields", a.Fields)
	}
	var out json.RawMessage
	if err := g.send(ctx, c, http.MethodGet, base+"?"+q.Encode(), nil, &out); err != nil {
		return "", err
	}
	if len(out) > maxStructure {
		return "", fmt.Errorf("%s: the structure of %s is %d KiB, more than the %d KiB one call returns; give fields to read a part of it", tool, m.Name, len(out)>>10, maxStructure>>10)
	}
	return line(m) + "\n\n" + string(out), nil
}

func (g *Google) batchUpdate(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_batch_update"
	var a struct {
		File     string
		Requests []map[string]json.RawMessage
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	switch {
	case len(a.Requests) == 0:
		return "", errors.New(tool + ": requests needs at least one request")
	case len(raw) > maxWrite:
		return "", fmt.Errorf("%s: the requests are larger than %d MiB", tool, maxWrite>>20)
	}
	for i, r := range a.Requests {
		if len(r) == 0 {
			return "", fmt.Errorf("%s: request %d names no change", tool, i+1)
		}
		for name := range r {
			for _, word := range closed {
				if strings.Contains(strings.ToLower(name), strings.ToLower(word)) {
					return "", tools.Refuse("%s: %s is not sent: it reaches beyond this file or changes who may edit it", tool, name)
				}
			}
		}
	}
	m, err := g.item(ctx, c, tool, a.File, "")
	if err != nil {
		return "", err
	}
	base, err := g.editor(tool, m)
	if err != nil {
		return "", err
	}
	var out json.RawMessage
	if err := g.send(ctx, c, http.MethodPost, base+":batchUpdate", map[string]any{"requests": a.Requests}, &out); err != nil {
		return "", err
	}
	if len(out) > maxStructure {
		out = json.RawMessage(`"(the replies are too large to show; the change was made)"`)
	}
	return fmt.Sprintf("changed %s (id %s) — %s\n\n%s", m.Name, m.ID, m.WebViewLink, out), nil
}

type slideText struct {
	TextElements []struct {
		TextRun struct {
			Content string `json:"content"`
		} `json:"textRun"`
	} `json:"textElements"`
}

func (t slideText) String() string {
	var b strings.Builder
	for _, e := range t.TextElements {
		b.WriteString(e.TextRun.Content)
	}
	return strings.TrimSpace(b.String())
}

type presentation struct {
	RevisionID string `json:"revisionId"`
	Slides     []struct {
		ObjectID     string `json:"objectId"`
		PageElements []struct {
			Shape struct {
				Text slideText `json:"text"`
			} `json:"shape"`
			Table struct {
				TableRows []struct {
					TableCells []struct {
						Text slideText `json:"text"`
					} `json:"tableCells"`
				} `json:"tableRows"`
			} `json:"table"`
		} `json:"pageElements"`
	} `json:"slides"`
}

// slides reads a presentation's slides in order. With text it also reads what each one says.
// ponytail: text inside grouped shapes is not read; walk elementGroup.children when a deck needs it.
func (g *Google) slides(ctx context.Context, c tools.Creds, id string, text bool) (presentation, error) {
	fields := "revisionId,slides(objectId)"
	if text {
		const run = "text(textElements(textRun(content)))"
		fields = "revisionId,slides(objectId,pageElements(shape(" + run + "),table(tableRows(tableCells(" + run + ")))))"
	}
	var p presentation
	to := g.SlidesBase + "/presentations/" + url.PathEscape(id) + "?" + url.Values{"fields": {fields}}.Encode()
	return p, g.send(ctx, c, http.MethodGet, to, nil, &p)
}

func (g *Google) slidesRead(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_slides_read"
	var a struct{ File string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSlides)
	if err != nil {
		return "", err
	}
	p, err := g.slides(ctx, c, m.ID, true)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%d slides\n", line(m), len(p.Slides))
	for i, s := range p.Slides {
		fmt.Fprintf(&b, "\nSlide %d\n", i+1)
		empty := true
		for _, e := range s.PageElements {
			lines := []string{e.Shape.Text.String()}
			for _, row := range e.Table.TableRows {
				cells := make([]string, len(row.TableCells))
				for j, cell := range row.TableCells {
					cells[j] = strings.Join(strings.Fields(cell.Text.String()), " ")
				}
				lines = append(lines, strings.Join(cells, " | "))
			}
			for _, l := range lines {
				if l != "" {
					b.WriteString(l + "\n")
					empty = false
				}
			}
		}
		if empty {
			b.WriteString("(no text)\n")
		}
	}
	return b.String(), nil
}

func (g *Google) slidesArrange(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_slides_arrange"
	var a struct {
		File, Action string
		Slide, To    int
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	switch {
	case a.Action != "duplicate" && a.Action != "delete" && a.Action != "move":
		return "", errors.New(tool + ": action must be duplicate, delete or move")
	case a.Action == "move" && a.To == 0:
		return "", errors.New(tool + ": a move needs to, the position the slide should end up at")
	case a.Action != "move" && a.To != 0:
		return "", errors.New(tool + ": to is only for a move")
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSlides)
	if err != nil {
		return "", err
	}
	p, err := g.slides(ctx, c, m.ID, false)
	if err != nil {
		return "", err
	}
	n := len(p.Slides)
	if a.Slide < 1 || a.Slide > n {
		return "", fmt.Errorf("%s: %s has %d slides, so there is no slide %d", tool, m.Name, n, a.Slide)
	}
	id := p.Slides[a.Slide-1].ObjectID
	var request map[string]any
	var done string
	switch a.Action {
	case "duplicate":
		request = map[string]any{"duplicateObject": map[string]any{"objectId": id}}
		done = fmt.Sprintf("duplicated slide %d of %s; the copy is slide %d", a.Slide, m.Name, a.Slide+1)
	case "delete":
		request = map[string]any{"deleteObject": map[string]any{"objectId": id}}
		done = fmt.Sprintf("deleted slide %d of %s", a.Slide, m.Name)
	case "move":
		if a.To < 1 || a.To > n || a.To == a.Slide {
			return "", fmt.Errorf("%s: to must be another position from 1 to %d", tool, n)
		}
		// Slides counts the target among the slides as they stand before the move.
		at := a.To - 1
		if a.To > a.Slide {
			at = a.To
		}
		request = map[string]any{"updateSlidesPosition": map[string]any{"slideObjectIds": []string{id}, "insertionIndex": at}}
		done = fmt.Sprintf("moved slide %d of %s to position %d", a.Slide, m.Name, a.To)
	}
	// The revision pins the slide numbers: Slides refuses the change if the deck was edited since they were read.
	body := map[string]any{"requests": []any{request}, "writeControl": map[string]any{"requiredRevisionId": p.RevisionID}}
	if err := g.send(ctx, c, http.MethodPost, g.SlidesBase+"/presentations/"+url.PathEscape(m.ID)+":batchUpdate", body, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s (id %s) — %s", done, m.ID, m.WebViewLink), nil
}

func (g *Google) sheetsRows(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_sheets_rows"
	var a struct {
		File, Tab, Action string
		Row, Count        int
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Count == 0 {
		a.Count = 1
	}
	switch {
	case a.Action != "insert" && a.Action != "delete":
		return "", errors.New(tool + ": action must be insert or delete")
	case a.Tab == "":
		return "", errors.New(tool + ": tab is required")
	case a.Row < 1:
		return "", errors.New(tool + ": row counts from 1")
	case a.Count < 1 || a.Count > maxRows:
		return "", fmt.Errorf("%s: count must be from 1 to %d", tool, maxRows)
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSheet)
	if err != nil {
		return "", err
	}
	var s struct {
		Sheets []struct {
			Properties struct {
				SheetID int    `json:"sheetId"`
				Title   string `json:"title"`
			} `json:"properties"`
		} `json:"sheets"`
	}
	base := g.SheetsBase + "/spreadsheets/" + url.PathEscape(m.ID)
	if err := g.send(ctx, c, http.MethodGet, base+"?"+url.Values{"fields": {"sheets.properties(sheetId,title)"}}.Encode(), nil, &s); err != nil {
		return "", err
	}
	sheet, names := -1, []string{}
	for _, t := range s.Sheets {
		names = append(names, t.Properties.Title)
		if t.Properties.Title == a.Tab {
			sheet = t.Properties.SheetID
		}
	}
	if sheet < 0 {
		return "", fmt.Errorf("%s: %s has no tab %q; its tabs are %s", tool, m.Name, a.Tab, strings.Join(names, ", "))
	}
	rows := map[string]any{"sheetId": sheet, "dimension": "ROWS", "startIndex": a.Row - 1, "endIndex": a.Row - 1 + a.Count}
	request := map[string]any{"deleteDimension": map[string]any{"range": rows}}
	done := fmt.Sprintf("deleted %d rows from row %d", a.Count, a.Row)
	if a.Action == "insert" {
		// The new rows take the format of the row above; the first row has none above it, and Sheets refuses to be asked.
		request = map[string]any{"insertDimension": map[string]any{"range": rows, "inheritFromBefore": a.Row > 1}}
		done = fmt.Sprintf("inserted %d rows at row %d", a.Count, a.Row)
	}
	if err := g.send(ctx, c, http.MethodPost, base+":batchUpdate", map[string]any{"requests": []any{request}}, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s of %s in %s (id %s) — %s", done, a.Tab, m.Name, m.ID, m.WebViewLink), nil
}
