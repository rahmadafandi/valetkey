package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf16"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

type docParagraph struct {
	ParagraphStyle struct {
		NamedStyleType string `json:"namedStyleType"`
	} `json:"paragraphStyle"`
	Elements []struct {
		TextRun struct {
			Content string `json:"content"`
		} `json:"textRun"`
	} `json:"elements"`
}

func (p *docParagraph) text() string {
	var b strings.Builder
	for _, e := range p.Elements {
		b.WriteString(e.TextRun.Content)
	}
	return strings.TrimSpace(b.String())
}

type docElement struct {
	StartIndex int           `json:"startIndex"`
	EndIndex   int           `json:"endIndex"`
	Paragraph  *docParagraph `json:"paragraph"`
	Table      *struct {
		TableRows []struct {
			TableCells []struct {
				Content []docElement `json:"content"`
			} `json:"tableCells"`
		} `json:"tableRows"`
	} `json:"table"`
}

type document struct {
	RevisionID string `json:"revisionId"`
	Body       struct {
		Content []docElement `json:"content"`
	} `json:"body"`
}

// headingLevels ranks the styles that start a section; a section ends at the next heading of its rank or above.
var headingLevels = map[string]int{"TITLE": 0, "HEADING_1": 1, "HEADING_2": 2, "HEADING_3": 3, "HEADING_4": 4, "HEADING_5": 5, "HEADING_6": 6}

// docStyles are the styles google_docs_insert gives a new paragraph, by the name a caller uses.
var docStyles = map[string]string{"": "NORMAL_TEXT", "normal": "NORMAL_TEXT", "title": "TITLE", "heading1": "HEADING_1", "heading2": "HEADING_2",
	"heading3": "HEADING_3", "heading4": "HEADING_4", "heading5": "HEADING_5", "heading6": "HEADING_6"}

// document reads a Doc's structure: where each paragraph and table sits, and what it says.
// ponytail: only the first tab, and no table inside a table cell; read those when a Doc needs them.
func (g *Google) document(ctx context.Context, c tools.Creds, id string) (document, error) {
	const para = "startIndex,endIndex,paragraph(paragraphStyle(namedStyleType),elements(textRun(content)))"
	fields := "revisionId,body(content(" + para + ",table(tableRows(tableCells(content(" + para + "))))))"
	var d document
	return d, g.send(ctx, c, http.MethodGet, g.DocsBase+"/documents/"+url.PathEscape(id)+"?"+url.Values{"fields": {fields}}.Encode(), nil, &d)
}

// docUpdate sends requests that hold only if the Doc is still at the revision its positions were read from.
func (g *Google) docUpdate(ctx context.Context, c tools.Creds, id, revision string, requests ...any) error {
	body := map[string]any{"requests": requests, "writeControl": map[string]any{"requiredRevisionId": revision}}
	return g.send(ctx, c, http.MethodPost, g.DocsBase+"/documents/"+url.PathEscape(id)+":batchUpdate", body, nil)
}

// one picks the single match of find among texts: the only one that equals it, or else the only one that contains it.
func one(tool, what, find string, texts []string) (int, error) {
	for _, exact := range []bool{true, false} {
		at, n := -1, 0
		for i, t := range texts {
			if t == find || !exact && strings.Contains(t, find) {
				at, n = i, n+1
			}
		}
		if n == 1 {
			return at, nil
		}
		if n > 1 {
			return 0, fmt.Errorf("%s: %d %ss match %q; quote more of the one you mean", tool, n, what, find)
		}
	}
	return 0, fmt.Errorf("%s: no %s holds %q; the match is exact and case-sensitive", tool, what, find)
}

func (g *Google) docsDeleteSection(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_docs_delete_section"
	var a struct{ File, Heading string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Heading = strings.TrimSpace(a.Heading); a.Heading == "" {
		return "", errors.New(tool + ": heading is required")
	}
	m, err := g.item(ctx, c, tool, a.File, mimeDoc)
	if err != nil {
		return "", err
	}
	d, err := g.document(ctx, c, m.ID)
	if err != nil {
		return "", err
	}
	content := d.Body.Content
	var names []string
	var where []int
	for i, e := range content {
		if e.Paragraph != nil {
			if _, ok := headingLevels[e.Paragraph.ParagraphStyle.NamedStyleType]; ok {
				names, where = append(names, e.Paragraph.text()), append(where, i)
			}
		}
	}
	n, err := one(tool, "heading", a.Heading, names)
	if err != nil {
		return "", fmt.Errorf("%w; the headings are %s", err, strings.Join(names, ", "))
	}
	first := where[n]
	level := headingLevels[content[first].Paragraph.ParagraphStyle.NamedStyleType]
	// A Doc keeps its last line break, so a section that runs to the end stops just short of it.
	end := content[len(content)-1].EndIndex - 1
	for _, i := range where[n+1:] {
		if headingLevels[content[i].Paragraph.ParagraphStyle.NamedStyleType] <= level {
			end = content[i].StartIndex
			break
		}
	}
	del := map[string]any{"deleteContentRange": map[string]any{"range": map[string]any{"startIndex": content[first].StartIndex, "endIndex": end}}}
	if err := g.docUpdate(ctx, c, m.ID, d.RevisionID, del); err != nil {
		return "", err
	}
	return fmt.Sprintf("deleted the section %q from %s (id %s) — %s", names[n], m.Name, m.ID, m.WebViewLink), nil
}

func (g *Google) docsInsert(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_docs_insert"
	var a struct{ File, After, Text, Style string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	style, ok := docStyles[strings.ToLower(strings.ReplaceAll(a.Style, " ", ""))]
	a.Text = strings.Trim(a.Text, "\n")
	switch {
	case a.After == "":
		return "", errors.New(tool + ": after is required: text of the paragraph the new text should follow")
	case a.Text == "":
		return "", errors.New(tool + ": text is required")
	case !ok:
		return "", errors.New(tool + ": style must be normal, title, or heading 1 to heading 6")
	}
	if err := tooLong(tool, a.Text); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeDoc)
	if err != nil {
		return "", err
	}
	d, err := g.document(ctx, c, m.ID)
	if err != nil {
		return "", err
	}
	var texts []string
	var ends []int
	var walk func([]docElement)
	walk = func(content []docElement) {
		for _, e := range content {
			if e.Paragraph != nil {
				texts, ends = append(texts, e.Paragraph.text()), append(ends, e.EndIndex)
			}
			if e.Table != nil {
				for _, row := range e.Table.TableRows {
					for _, cell := range row.TableCells {
						walk(cell.Content)
					}
				}
			}
		}
	}
	walk(d.Body.Content)
	n, err := one(tool, "paragraph", a.After, texts)
	if err != nil {
		return "", err
	}
	// The text goes in ahead of the paragraph's own line break, and Docs counts places in UTF-16 units.
	at := ends[n] - 1
	size := len(utf16.Encode([]rune(a.Text)))
	err = g.docUpdate(ctx, c, m.ID, d.RevisionID,
		map[string]any{"insertText": map[string]any{"location": map[string]any{"index": at}, "text": "\n" + a.Text}},
		// New paragraphs would take the style of the one they follow, so each is given its own.
		map[string]any{"updateParagraphStyle": map[string]any{
			"range":          map[string]any{"startIndex": at + 1, "endIndex": at + 1 + size},
			"paragraphStyle": map[string]any{"namedStyleType": style}, "fields": "namedStyleType",
		}})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("inserted %d paragraphs into %s (id %s) — %s", strings.Count(a.Text, "\n")+1, m.Name, m.ID, m.WebViewLink), nil
}

// tableRow finds the one table row holding find: the table's place in the Doc, the row's number in it, and its cells.
func tableRow(tool, find string, d document) (table, row int, cells [][]docElement, err error) {
	type hit struct {
		table, row int
		cells      [][]docElement
	}
	var texts []string
	var hits []hit
	for _, e := range d.Body.Content {
		if e.Table == nil {
			continue
		}
		for r, tr := range e.Table.TableRows {
			h := hit{table: e.StartIndex, row: r}
			var words []string
			for _, cell := range tr.TableCells {
				h.cells = append(h.cells, cell.Content)
				for _, p := range cell.Content {
					if p.Paragraph != nil {
						words = append(words, p.Paragraph.text())
					}
				}
			}
			// A line break never appears inside a cell's text, so it keeps a match from spanning two cells.
			texts, hits = append(texts, strings.Join(words, "\n")), append(hits, h)
		}
	}
	n, err := one(tool, "table row", find, texts)
	if err != nil {
		return 0, 0, nil, err
	}
	return hits[n].table, hits[n].row, hits[n].cells, nil
}

func (g *Google) docsTableRow(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_docs_table_row"
	var a struct {
		File, Find, Action string
		Cells              []string
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	switch {
	case a.Action != "insert" && a.Action != "delete":
		return "", errors.New(tool + ": action must be insert or delete")
	case a.Find == "":
		return "", errors.New(tool + ": find is required: text that only the row you mean holds")
	case a.Action == "delete" && len(a.Cells) > 0:
		return "", errors.New(tool + ": cells is only for an insert")
	}
	if err := tooLong(tool, strings.Join(a.Cells, "")); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeDoc)
	if err != nil {
		return "", err
	}
	d, err := g.document(ctx, c, m.ID)
	if err != nil {
		return "", err
	}
	table, row, cells, err := tableRow(tool, a.Find, d)
	if err != nil {
		return "", err
	}
	if len(a.Cells) > len(cells) {
		return "", fmt.Errorf("%s: that row has %d cells, and %d were given", tool, len(cells), len(a.Cells))
	}
	at := map[string]any{"tableStartLocation": map[string]any{"index": table}, "rowIndex": row, "columnIndex": 0}
	tail := fmt.Sprintf("%s (id %s) — %s", m.Name, m.ID, m.WebViewLink)
	if a.Action == "delete" {
		if err := g.docUpdate(ctx, c, m.ID, d.RevisionID, map[string]any{"deleteTableRow": map[string]any{"tableCellLocation": at}}); err != nil {
			return "", err
		}
		return "deleted a row from " + tail, nil
	}
	if err := g.docUpdate(ctx, c, m.ID, d.RevisionID, map[string]any{"insertTableRow": map[string]any{"tableCellLocation": at, "insertBelow": true}}); err != nil {
		return "", err
	}
	if strings.Join(a.Cells, "") == "" {
		return "inserted a row into " + tail, nil
	}
	// The new row's places are read back rather than worked out, since merged cells shift them.
	left := fmt.Errorf("%s: the new row is in %s but could not be filled, so it is empty; delete it or fill it by hand", tool, m.Name)
	d, err = g.document(ctx, c, m.ID)
	if err != nil {
		return "", left
	}
	var fresh [][]docElement
	for _, e := range d.Body.Content {
		if e.Table != nil && e.StartIndex == table && row+1 < len(e.Table.TableRows) {
			for _, cell := range e.Table.TableRows[row+1].TableCells {
				fresh = append(fresh, cell.Content)
			}
		}
	}
	var fill []any
	// From the last cell back, so that no text moves a place still to be written.
	for i := len(a.Cells) - 1; i >= 0; i-- {
		if a.Cells[i] == "" {
			continue
		}
		if i >= len(fresh) || len(fresh[i]) == 0 {
			return "", left
		}
		fill = append(fill, map[string]any{"insertText": map[string]any{"location": map[string]any{"index": fresh[i][0].StartIndex}, "text": a.Cells[i]}})
	}
	if err := g.docUpdate(ctx, c, m.ID, d.RevisionID, fill...); err != nil {
		return "", left
	}
	return "inserted a row into " + tail, nil
}
