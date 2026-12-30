package google

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func runTool(t *testing.T, g *Google, ctx context.Context, name string, args map[string]any) (string, error) {
	t.Helper()
	raw, _ := json.Marshal(args)
	for _, tool := range g.Tools() {
		if tool.Name == name {
			return tool.Run(ctx, creds, raw)
		}
	}
	t.Fatalf("no tool %s", name)
	return "", nil
}

func TestWhichToolsWrite(t *testing.T) {
	_, g := newFake(t)
	var names []string
	for _, tool := range g.Tools() {
		names = append(names, tool.Name)
		if reads := strings.HasSuffix(tool.Name, "_read") || tool.Name == "google_drive_search" || tool.Name == "google_drive_list"; tool.Destructive == reads || tool.Unscoped {
			t.Errorf("%s: destructive %v, unscoped %v", tool.Name, tool.Destructive, tool.Unscoped)
		}
	}
	if got := strings.Join(names, ","); got != "google_drive_search,google_drive_list,google_drive_read,google_sheets_read,google_slides_read,google_structure_read,google_drive_create,google_drive_move,google_drive_copy,google_drive_trash,google_docs_append,google_docs_replace,google_docs_insert,google_docs_delete_section,google_docs_table_row,google_sheets_write,google_sheets_append,google_sheets_rows,google_slides_add,google_slides_replace,google_slides_arrange,google_batch_update,google_calendar_list_read,google_calendar_events_read,google_calendar_freebusy_read,google_calendar_event_create,google_calendar_event_update,google_calendar_event_delete" {
		t.Errorf("tools: %s", got)
	}
	var _ tools.Integration = g
	var _ tools.Scoper = g
	var _ tools.Connector = g
}

func TestRead(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	ctx := scoped(folderA)

	out, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": "https://docs.google.com/document/d/" + docInside + "/edit"})
	if err != nil || !strings.HasPrefix(out, "NDA draft — Google Doc — modified 2026-12-01T03:04:05.000Z — id "+docInside+" — https://drive.google.com/open?id="+docInside+"\n\n# NDA") {
		t.Errorf("doc: %q %v", out, err)
	}
	if q := f.queries["content:"+docInside]; !strings.Contains(q, "mimeType=text%2Fmarkdown") || !strings.Contains(q, "supportsAllDrives=true") {
		t.Errorf("doc export query: %s", q)
	}
	if out, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": sheetInside}); err != nil || !strings.HasSuffix(out, "no,party\n1,Acme") ||
		!strings.Contains(f.queries["content:"+sheetInside], "mimeType=text%2Fcsv") {
		t.Errorf("sheet: %q %v", out, err)
	}
	if out, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": textInside}); err != nil || !strings.HasSuffix(out, "plain notes about termination") ||
		!strings.Contains(f.queries["content:"+textInside], "alt=media") {
		t.Errorf("text blob: %q %v", out, err)
	}

	_, err = runTool(t, g, ctx, "google_drive_read", map[string]any{"file": pdfInside})
	if err == nil || !strings.Contains(err.Error(), "cannot read files of type application/pdf yet") || !strings.Contains(err.Error(), "scan.pdf") || f.calls["content:"+pdfInside] != 0 {
		t.Errorf("pdf: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": subFolder}); err == nil || !strings.Contains(err.Error(), "google_drive_list") {
		t.Errorf("folder: %v", err)
	}

	for name, file := range map[string]string{"outside": secretDoc, "shortcut pointing outside": linkOut} {
		_, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": file})
		if !tools.IsRefusal(err) || strings.Contains(err.Error(), "Payroll") || strings.Contains(err.Error(), "Salaries") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if f.calls["content:"+secretDoc] != 0 {
		t.Error("the content of a file outside the scope was fetched")
	}

	out, err = runTool(t, g, ctx, "google_drive_read", map[string]any{"file": linkIn})
	if err != nil || !strings.HasPrefix(out, "NDA draft — Google Doc") || !strings.Contains(out, "opened through the shortcut NDA shortcut (id "+linkIn+")") || !strings.Contains(out, "# NDA") {
		t.Errorf("shortcut inside: %q %v", out, err)
	}
	if _, err := runTool(t, g, ctx, "google_drive_read", map[string]any{"file": "nope"}); err == nil || tools.IsRefusal(err) {
		t.Errorf("bad id: %v", err)
	}
	if out, err := runTool(t, g, context.Background(), "google_drive_read", map[string]any{"file": secretDoc}); err != nil || !strings.Contains(out, "Salaries") {
		t.Errorf("signed-in client: %q %v", out, err)
	}
}

func TestList(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	ctx := scoped(folderA)

	out, err := runTool(t, g, ctx, "google_drive_list", map[string]any{"folder": folderA})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	if len(lines) != 6 || !strings.HasPrefix(lines[0], "Contracts — folder — ") {
		t.Errorf("list of A (folders first, 6 children):\n%s", out)
	}
	if !strings.Contains(out, "Payroll shortcut — shortcut — ") || !strings.Contains(out, "→ shortcut to "+secretDoc) {
		t.Errorf("shortcut line:\n%s", out)
	}
	if q := f.queries["/files"]; !strings.Contains(q, "includeItemsFromAllDrives=true") || !strings.Contains(q, "supportsAllDrives=true") || !strings.Contains(q, "trashed") {
		t.Errorf("list query: %s", q)
	}
	if _, err := runTool(t, g, ctx, "google_drive_list", map[string]any{"folder": folderB}); !tools.IsRefusal(err) {
		t.Errorf("list of B: %v", err)
	}
	_, err = runTool(t, g, ctx, "google_drive_list", map[string]any{"folder": "root"})
	if !tools.IsRefusal(err) || !strings.Contains(err.Error(), folderA) {
		t.Errorf("root under a limiting scope: %v", err)
	}
	if out, err := runTool(t, g, scoped("*"), "google_drive_list", map[string]any{"folder": "root"}); err != nil || !strings.Contains(out, "Legal — folder") || !strings.Contains(out, "HR — folder") {
		t.Errorf("root under *: %q %v", out, err)
	}
	if _, err := runTool(t, g, ctx, "google_drive_list", map[string]any{"folder": docInside}); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("list of a file: %v", err)
	}
	if out, err := runTool(t, g, ctx, "google_drive_list", map[string]any{"folder": subFolder}); err != nil || !strings.HasPrefix(out, "NDA draft — Google Doc") {
		t.Errorf("list of a subfolder: %q %v", out, err)
	}
}

func TestSearch(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	ctx := scoped(folderA)

	// "search hides outside": Payroll and the partner's file match too.
	out, err := runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "termination"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"NDA draft", "notes.txt", "scan.pdf"} {
		if !strings.Contains(out, want) {
			t.Errorf("search misses %s:\n%s", want, out)
		}
	}
	for _, hidden := range []string{"Payroll", secretDoc, "From a partner", orphanDoc, "hidden", "outside", "more"} {
		if strings.Contains(out, hidden) {
			t.Errorf("search leaks %q:\n%s", hidden, out)
		}
	}
	if q := f.queries["/files"]; !strings.Contains(q, "includeItemsFromAllDrives=true") || !strings.Contains(q, "corpora=allDrives") {
		t.Errorf("search query: %s", q)
	}

	if out, err := runTool(t, g, context.Background(), "google_drive_search", map[string]any{"query": "termination"}); err != nil || !strings.Contains(out, "Payroll") {
		t.Errorf("signed-in client sees everything: %q %v", out, err)
	}
	if out, err := runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "termination", "limit": 1}); err != nil || strings.Count(out, "\n") != 0 {
		t.Errorf("limit 1:\n%s (%v)", out, err)
	}
	if out, err := runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "zebra"}); err != nil || out != "No files match." {
		t.Errorf("no match: %q %v", out, err)
	}

	out, err = runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "termination", "folder": folderA})
	if err != nil || !strings.Contains(out, "notes.txt") || strings.Contains(out, "NDA draft") {
		t.Errorf("search in a folder is its direct children:\n%s (%v)", out, err)
	}
	if q, _ := urlUnescape(f.queries["/files"]); !strings.Contains(q, "'"+folderA+"' in parents") {
		t.Errorf("folder search query: %s", q)
	}
	if _, err := runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "x", "folder": folderB}); !tools.IsRefusal(err) {
		t.Errorf("search in a folder outside: %v", err)
	}

	runTool(t, g, ctx, "google_drive_search", map[string]any{"query": `it's a \ test`})
	if q, _ := urlUnescape(f.queries["/files"]); !strings.Contains(q, `fullText contains 'it\'s a \\ test'`) {
		t.Errorf("escaped query: %s", q)
	}
	if _, err := runTool(t, g, ctx, "google_drive_search", map[string]any{"query": "  "}); err == nil {
		t.Error("an empty query was accepted")
	}

	g.searchBudget = 2
	out, err = runTool(t, g, scoped(sharedDrive), "google_drive_search", map[string]any{"query": "termination"})
	if err != nil || !strings.Contains(out, "search stopped early: too many files to check against this token's scope") || strings.Contains(out, "Payroll") {
		t.Errorf("over budget: %q %v", out, err)
	}
}

// A scoped search that runs out of pages has not seen everything, and says so.
func TestSearchSaysWhenItRanOutOfPages(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	f.endless = true
	out, err := runTool(t, g, scoped(sharedDrive), "google_drive_search", map[string]any{"query": "termination"})
	if err != nil || !strings.Contains(out, "search stopped early") || strings.Contains(out, "No files match") {
		t.Errorf("out of pages: %q %v", out, err)
	}
}

// A lookup that fails while results are checked must not name what it looked up.
func TestSearchErrorNamesNoHiddenFile(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{folderB: 500})
	_, err := runTool(t, g, scoped(folderA), "google_drive_search", map[string]any{"query": "termination"})
	if err == nil || strings.Contains(err.Error(), folderB) || strings.Contains(err.Error(), secretDoc) {
		t.Errorf("search error: %v", err)
	}
}
