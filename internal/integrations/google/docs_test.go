package google

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func docPara(start, end int, style, text string) string {
	return `{"startIndex":` + itoa(start) + `,"endIndex":` + itoa(end) + `,"paragraph":{"paragraphStyle":{"namedStyleType":"` + style +
		`"},"elements":[{"textRun":{"content":"` + text + `\n"}}]}}`
}

func docCell(at int, text string) string {
	return `{"startIndex":` + itoa(at) + `,"endIndex":` + itoa(at+len(text)+2) + `,"content":[` + docPara(at+1, at+len(text)+2, "NORMAL_TEXT", text) + `]}`
}

func itoa(n int) string { return strconv.Itoa(n) }

// docBody is a Doc with two top sections, a sub-section and a table; extraRow adds the row an insert leaves behind.
func docBody(extraRow bool) string {
	return `{"revisionId":"rev9","tabs":[{"documentTab":` + docTab(extraRow) + `}]}`
}

// docTab is docBody's one tab, as Docs returns a tab's content.
func docTab(extraRow bool) string {
	rows := `{"startIndex":19,"endIndex":32,"tableCells":[` + docCell(20, "Item") + `,` + docCell(26, "Days") + `]},` +
		`{"startIndex":32,"endIndex":46,"tableCells":[` + docCell(33, "Engine") + `,` + docCell(41, "3 md") + `]}`
	if extraRow {
		rows += `,{"startIndex":46,"endIndex":51,"tableCells":[` + docCell(47, "") + `,` + docCell(49, "") + `]}`
	}
	return `{"body":{"content":[{"endIndex":1,"sectionBreak":{}},` +
		docPara(1, 7, "HEADING_1", "Scope") + `,` + docPara(7, 18, "NORMAL_TEXT", "Intro text") + `,` +
		`{"startIndex":18,"endIndex":52,"table":{"tableRows":[` + rows + `]}},` +
		docPara(52, 60, "HEADING_2", "Details") + `,` + docPara(60, 65, "NORMAL_TEXT", "More") + `,` +
		docPara(65, 78, "HEADING_1", "Out of Scope") + `,` + docPara(78, 86, "NORMAL_TEXT", "Nothing") + `]}}`
}

func TestDocsTabs(t *testing.T) {
	f, g, ctx := writable(t, "")
	var sent []string
	f.write = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"revisionId":"rev9","tabs":[{"tabProperties":{"tabId":"t.0","title":"Notes"},"documentTab":{"body":{"content":[` +
				docPara(1, 7, "NORMAL_TEXT", "Hello") + `]}},"childTabs":[{"tabProperties":{"tabId":"t.2","title":"Blueprint"},"documentTab":` + docTab(false) + `}]}]}`))
			return
		}
		sent = append(sent, f.bodies[r.URL.Path])
		w.Write([]byte(`{}`))
	}
	for tool, c := range map[string]struct {
		args map[string]any
		want string
	}{
		"google_docs_delete_section": {map[string]any{"heading": "Details"}, `"range":{"endIndex":65,"startIndex":52,"tabId":"t.2"}`},
		"google_docs_insert":         {map[string]any{"after": "Intro text", "text": "x"}, `"location":{"index":17,"tabId":"t.2"}`},
		"google_docs_table_row":      {map[string]any{"find": "Engine", "action": "delete"}, `"tableStartLocation":{"index":18,"tabId":"t.2"}`},
	} {
		sent = nil
		c.args["file"], c.args["tab"] = docInside, "Blueprint"
		if _, err := runTool(t, g, ctx, tool, c.args); err != nil || len(sent) != 1 {
			t.Fatalf("%s in a tab: %v %v", tool, err, sent)
		}
		has(t, tool, sent[0], c.want)
	}
	has(t, "the read", f.queries["/docs/documents/"+docInside], "includeTabsContent=true")

	// Without a tab named, the first one is meant.
	sent = nil
	if _, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": docInside, "after": "Hello", "text": "x"}); err != nil || len(sent) != 1 {
		t.Fatalf("the first tab: %v %v", err, sent)
	}
	has(t, "the first tab", sent[0], `"location":{"index":6,"tabId":"t.0"}`, `"range":{"endIndex":8,"startIndex":7,"tabId":"t.0"}`)

	sent = nil
	if _, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": docInside, "tab": "Budget", "after": "Hello", "text": "x"}); err == nil ||
		!strings.Contains(err.Error(), "Notes, Blueprint") || len(sent) != 0 {
		t.Errorf("an unknown tab: %v %v", err, sent)
	}
}

// docsFake answers a read with the Doc, the second and later reads with the row an insert added, and keeps every write.
func docsFake(t *testing.T) (*[]string, *Google, context.Context) {
	f, g, ctx := writable(t, "")
	var sent []string
	reads := 0
	f.write = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			reads++
			w.Write([]byte(docBody(reads > 1)))
			return
		}
		sent = append(sent, f.bodies[r.URL.Path])
		w.Write([]byte(`{}`))
	}
	return &sent, g, ctx
}

func TestDocsDeleteSection(t *testing.T) {
	for heading, want := range map[string]string{
		"Scope":        `"deleteContentRange":{"range":{"endIndex":65,"startIndex":1}}`,  // takes its sub-section along
		"Details":      `"deleteContentRange":{"range":{"endIndex":65,"startIndex":52}}`, // stops at the next heading above it
		"Out of Scope": `"deleteContentRange":{"range":{"endIndex":85,"startIndex":65}}`, // a Doc keeps its last line break
	} {
		sent, g, ctx := docsFake(t)
		out, err := runTool(t, g, ctx, "google_docs_delete_section", map[string]any{"file": docInside, "heading": heading})
		if err != nil || !strings.HasPrefix(out, `deleted the section "`+heading+`" from NDA draft`) || len(*sent) != 1 {
			t.Fatalf("%s: %q %v %v", heading, out, err, *sent)
		}
		has(t, heading, (*sent)[0], want, `"writeControl":{"requiredRevisionId":"rev9"}`)
	}
	sent, g, ctx := docsFake(t)
	if _, err := runTool(t, g, ctx, "google_docs_delete_section", map[string]any{"file": docInside, "heading": "Intro text"}); err == nil ||
		!strings.Contains(err.Error(), "Scope, Details, Out of Scope") {
		t.Errorf("a paragraph that is no heading: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_docs_delete_section", map[string]any{"file": secretDoc, "heading": "Scope"}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if len(*sent) != 0 {
		t.Errorf("a refused call reached Docs: %v", *sent)
	}
}

func TestDocsInsert(t *testing.T) {
	sent, g, ctx := docsFake(t)
	out, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": docInside, "after": "Intro text", "text": "New para\nSécond"})
	if err != nil || !strings.HasPrefix(out, "inserted 2 paragraphs into NDA draft") || len(*sent) != 1 {
		t.Fatalf("insert: %q %v %v", out, err, *sent)
	}
	// The new paragraphs would take the style of the one they follow, so each is given its own.
	has(t, "insert", (*sent)[0], `"insertText":{"location":{"index":17},"text":"\nNew para\nSécond"}`,
		`"updateParagraphStyle":{"fields":"namedStyleType","paragraphStyle":{"namedStyleType":"NORMAL_TEXT"},"range":{"endIndex":33,"startIndex":18}}`,
		`"writeControl":{"requiredRevisionId":"rev9"}`)

	if _, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": docInside, "after": "Scope", "text": "Risks", "style": "heading 2"}); err != nil {
		t.Fatalf("a heading: %v", err)
	}
	has(t, "a heading", (*sent)[1], `"namedStyleType":"HEADING_2"`)
	// A paragraph in a table cell is a place too.
	if _, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": docInside, "after": "3 md", "text": "x"}); err != nil {
		t.Errorf("in a cell: %v", err)
	}

	before := len(*sent)
	for name, args := range map[string]map[string]any{
		"text found in two paragraphs": {"after": "e", "text": "x"},
		"text found nowhere":           {"after": "Budget", "text": "x"},
		"no text":                      {"after": "Scope", "text": ""},
		"no place":                     {"text": "x"},
		"an unknown style":             {"after": "Scope", "text": "x", "style": "fancy"},
	} {
		args["file"] = docInside
		if _, err := runTool(t, g, ctx, "google_docs_insert", args); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if _, err := runTool(t, g, ctx, "google_docs_insert", map[string]any{"file": secretDoc, "after": "Scope", "text": "x"}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if len(*sent) != before {
		t.Errorf("a refused call reached Docs: %v", (*sent)[before:])
	}
}

func TestDocsTableRow(t *testing.T) {
	sent, g, ctx := docsFake(t)
	const at = `"tableCellLocation":{"columnIndex":0,"rowIndex":1,"tableStartLocation":{"index":18}}`
	out, err := runTool(t, g, ctx, "google_docs_table_row", map[string]any{"file": docInside, "find": "Engine", "action": "insert", "cells": []any{"Dashboard", "2 md"}})
	if err != nil || !strings.HasPrefix(out, "inserted a row into NDA draft") || len(*sent) != 2 {
		t.Fatalf("insert: %q %v %v", out, err, *sent)
	}
	has(t, "the row", (*sent)[0], `"insertTableRow":{"insertBelow":true,`+at+`}`, `"requiredRevisionId":"rev9"`)
	// The cells are filled from the last one back, so that no text moves a place still to be written.
	has(t, "its cells", (*sent)[1], `[{"insertText":{"location":{"index":50},"text":"2 md"}},{"insertText":{"location":{"index":48},"text":"Dashboard"}}]`)

	// A row with no cells given is left empty and takes one request.
	*sent = nil
	if _, err := runTool(t, g, ctx, "google_docs_table_row", map[string]any{"file": docInside, "find": "Engine", "action": "insert"}); err != nil || len(*sent) != 1 {
		t.Errorf("an empty row: %v %v", err, *sent)
	}

	*sent = nil
	out, err = runTool(t, g, ctx, "google_docs_table_row", map[string]any{"file": docInside, "find": "Engine", "action": "delete"})
	if err != nil || !strings.HasPrefix(out, "deleted a row from NDA draft") || len(*sent) != 1 {
		t.Fatalf("delete: %q %v %v", out, err, *sent)
	}
	has(t, "delete", (*sent)[0], `"deleteTableRow":{`+at+`}`)

	*sent = nil
	for name, args := range map[string]map[string]any{
		"text found in two rows": {"find": "e", "action": "insert"},
		"text in no row":         {"find": "Intro text", "action": "delete"},
		"more cells than fit":    {"find": "Engine", "action": "insert", "cells": []any{"a", "b", "c"}},
		"cells on a delete":      {"find": "Engine", "action": "delete", "cells": []any{"a"}},
		"an unknown action":      {"find": "Engine", "action": "merge"},
		"nothing to find":        {"action": "insert"},
	} {
		args["file"] = docInside
		if _, err := runTool(t, g, ctx, "google_docs_table_row", args); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if _, err := runTool(t, g, ctx, "google_docs_table_row", map[string]any{"file": secretDoc, "find": "Engine", "action": "delete"}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if len(*sent) != 0 {
		t.Errorf("a refused call reached Docs: %v", *sent)
	}
}
