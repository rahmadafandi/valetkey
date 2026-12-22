package google

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

const (
	docBatch    = "/docs/documents/" + docInside + ":batchUpdate"
	sheetValues = "/sheets/spreadsheets/" + sheetInside + "/values/"
	slidesID    = "slidesInside001"
	slidesBatch = "/slides/presentations/" + slidesID + ":batchUpdate"
)

// writable is the fake tree plus a presentation, with every write answered by answer.
func writable(t *testing.T, answer string) (*fake, *Google, context.Context) {
	f, g := newFake(t)
	tr := tree()
	tr[slidesID] = map[string]any{"id": slidesID, "name": "Pitch", "mimeType": mimeSlides, "parents": []string{folderA}}
	driveTree(f, tr, map[string]int{})
	f.write = func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(answer)) }
	return f, g, scoped(folderA)
}

func has(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("%s lacks %q:\n%s", what, want, got)
		}
	}
}

func TestCreate(t *testing.T) {
	f, g, ctx := writable(t, `{"id":"newFile000001","name":"Minutes","mimeType":"`+mimeDoc+`","modifiedTime":"2026-12-21T00:00:00.000Z","webViewLink":"https://docs.google.com/document/d/newFile000001/edit"}`)

	out, err := runTool(t, g, ctx, "google_drive_create", map[string]any{"type": "doc", "name": "Minutes", "folder": subFolder, "content": "# Minutes\n\n- one"})
	if err != nil || !strings.HasPrefix(out, "created Minutes — Google Doc — ") || !strings.Contains(out, "id newFile000001") {
		t.Errorf("doc: %q %v", out, err)
	}
	has(t, "doc upload", f.bodies["/upload/files"], "POST multipart/related; boundary=", `"name":"Minutes"`, `"parents":["`+subFolder+`"]`,
		`"mimeType":"`+mimeDoc+`"`, "Content-Type: text/markdown", "# Minutes\n\n- one")
	has(t, "upload query", f.queries["/upload/files"], "uploadType=multipart", "supportsAllDrives=true")

	if _, err := runTool(t, g, ctx, "google_drive_create", map[string]any{"type": "sheet", "name": "Costs", "folder": folderA, "content": "item,cost\nrent,5"}); err != nil {
		t.Errorf("sheet: %v", err)
	}
	has(t, "sheet upload", f.bodies["/upload/files"], `"mimeType":"`+mimeSheet+`"`, "Content-Type: text/csv", "item,cost\nrent,5")

	// Nothing to convert: Drive is sent the file's description alone.
	for kind, mime := range map[string]string{"slides": mimeSlides, "folder": mimeFolder, "doc": mimeDoc} {
		if _, err := runTool(t, g, ctx, "google_drive_create", map[string]any{"type": kind, "name": "Empty", "folder": folderA}); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		has(t, kind, f.bodies["/drive/files"], "POST application/json", `"mimeType":"`+mime+`"`, `"parents":["`+folderA+`"]`)
	}

	f.calls["/upload/files"], f.calls["/drive/files"] = 0, 0
	for name, args := range map[string]map[string]any{
		"folder outside the scope": {"type": "doc", "name": "x", "folder": folderB},
		"no folder under a scope":  {"type": "doc", "name": "x"},
		"folder is a file":         {"type": "doc", "name": "x", "folder": docInside},
		"no name":                  {"type": "doc", "name": " ", "folder": subFolder},
		"unknown type":             {"type": "pdf", "name": "x", "folder": subFolder},
		"content for slides":       {"type": "slides", "name": "x", "folder": subFolder, "content": "a"},
	} {
		if _, err := runTool(t, g, ctx, "google_drive_create", args); err == nil {
			t.Errorf("%s: created", name)
		}
	}
	if _, err := runTool(t, g, ctx, "google_drive_create", map[string]any{"type": "doc", "name": "x", "folder": folderB}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if n := f.calls["/upload/files"] + f.calls["/drive/files"]; n != 0 {
		t.Errorf("a refused create reached Drive %d times", n)
	}

	// No token limit: the top of My Drive is fine, and Drive is sent no parent.
	if _, err := runTool(t, g, context.Background(), "google_drive_create", map[string]any{"type": "doc", "name": "Loose"}); err != nil || strings.Contains(f.bodies["/drive/files"], "parents") {
		t.Errorf("unlimited: %v\n%s", err, f.bodies["/drive/files"])
	}
}

func TestMoveAndTrash(t *testing.T) {
	f, g, ctx := writable(t, `{"id":"`+docInside+`","name":"NDA final","mimeType":"`+mimeDoc+`"}`)
	path := "/drive/files/" + docInside

	out, err := runTool(t, g, ctx, "google_drive_move", map[string]any{"file": docInside, "folder": folderA, "name": "NDA final"})
	if err != nil || !strings.HasPrefix(out, "moved NDA final — ") {
		t.Errorf("move: %q %v", out, err)
	}
	has(t, "move", f.bodies[path], "PATCH application/json", `{"name":"NDA final"}`)
	has(t, "move query", f.queries[path], "addParents="+folderA, "removeParents="+subFolder, "supportsAllDrives=true")

	// A rename alone moves nothing.
	if _, err := runTool(t, g, ctx, "google_drive_move", map[string]any{"file": docInside, "name": "NDA v2"}); err != nil || strings.Contains(f.queries[path], "addParents") {
		t.Errorf("rename: %v %s", err, f.queries[path])
	}

	if out, err := runTool(t, g, ctx, "google_drive_trash", map[string]any{"file": docInside}); err != nil || !strings.HasPrefix(out, "moved to the trash: ") {
		t.Errorf("trash: %q %v", out, err)
	}
	has(t, "trash", f.bodies[path], "PATCH application/json", `{"trashed":true}`)

	f.calls = map[string]int{}
	for name, call := range map[string][2]any{
		"move a file from outside": {"google_drive_move", map[string]any{"file": secretDoc, "folder": folderA}},
		"move a file to outside":   {"google_drive_move", map[string]any{"file": docInside, "folder": folderB}},
		"rename a file outside":    {"google_drive_move", map[string]any{"file": secretDoc, "name": "x"}},
		"trash a file outside":     {"google_drive_trash", map[string]any{"file": secretDoc}},
		"trash through a shortcut": {"google_drive_trash", map[string]any{"file": linkOut}},
	} {
		if _, err := runTool(t, g, ctx, call[0].(string), call[1].(map[string]any)); !tools.IsRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := runTool(t, g, ctx, "google_drive_move", map[string]any{"file": docInside}); err == nil {
		t.Error("a move with neither folder nor name was sent")
	}
	if _, err := runTool(t, g, ctx, "google_drive_move", map[string]any{"file": docInside, "folder": sheetInside}); err == nil {
		t.Error("moved into a file")
	}
	for p, n := range f.calls {
		if strings.HasPrefix(p, "/drive/") && n > 0 {
			t.Errorf("a refused call reached %s", p)
		}
	}
}

func TestDocsAppend(t *testing.T) {
	f, g, ctx := writable(t, `{"replies":[{}]}`)

	// A shortcut is written through to the file it points at.
	for _, file := range []string{docInside, linkIn} {
		f.bodies[docBatch] = ""
		out, err := runTool(t, g, ctx, "google_docs_append", map[string]any{"file": file, "text": "Decided: ship it."})
		if err != nil || !strings.Contains(out, "NDA draft") {
			t.Errorf("%s: %q %v", file, out, err)
		}
		has(t, file, f.bodies[docBatch], `"endOfSegmentLocation":{}`, `"text":"\nDecided: ship it."`)
	}

	before := len(f.bodies)
	for name, file := range map[string]string{"outside": secretDoc, "shortcut pointing outside": linkOut} {
		if _, err := runTool(t, g, ctx, "google_docs_append", map[string]any{"file": file, "text": "x"}); !tools.IsRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := runTool(t, g, ctx, "google_docs_append", map[string]any{"file": sheetInside, "text": "x"}); err == nil || !strings.Contains(err.Error(), "is a Google Sheet, not a Google Doc") {
		t.Errorf("sheet: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_docs_append", map[string]any{"file": docInside, "text": ""}); err == nil {
		t.Error("empty text was appended")
	}
	if len(f.bodies) != before {
		t.Errorf("a refused append reached Google: %v", f.calls)
	}
}

func TestReplace(t *testing.T) {
	changed := "2"
	f, g, ctx := writable(t, "")
	f.write = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"replies":[{"replaceAllText":{"occurrencesChanged":` + changed + `}}]}`))
	}
	for tool, at := range map[string][2]string{"google_docs_replace": {docInside, docBatch}, "google_slides_replace": {slidesID, slidesBatch}} {
		changed = "2"
		out, err := runTool(t, g, ctx, tool, map[string]any{"file": at[0], "find": "Acme", "replace": "Globex"})
		if err != nil || !strings.Contains(out, "replaced 2 occurrences") {
			t.Errorf("%s: %q %v", tool, out, err)
		}
		has(t, tool, f.bodies[at[1]], `"containsText":{"matchCase":true,"text":"Acme"}`, `"replaceText":"Globex"`)

		changed = "0"
		if _, err := runTool(t, g, ctx, tool, map[string]any{"file": at[0], "find": "Nope", "replace": "x"}); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%s, no match: %v", tool, err)
		}
		if _, err := runTool(t, g, ctx, tool, map[string]any{"file": at[0], "find": "", "replace": "x"}); err == nil {
			t.Errorf("%s: an empty find was sent", tool)
		}
		if _, err := runTool(t, g, ctx, tool, map[string]any{"file": secretDoc, "find": "a", "replace": "b"}); !tools.IsRefusal(err) {
			t.Errorf("%s, outside: %v", tool, err)
		}
	}
	if _, err := runTool(t, g, ctx, "google_slides_replace", map[string]any{"file": docInside, "find": "a", "replace": "b"}); err == nil || !strings.Contains(err.Error(), "not a Google Slides") {
		t.Errorf("a Doc given to the Slides tool: %v", err)
	}
}

func TestSlidesAdd(t *testing.T) {
	f, g, ctx := writable(t, `{"replies":[{"createSlide":{"objectId":"vkabc"}}]}`)
	out, err := runTool(t, g, ctx, "google_slides_add", map[string]any{"file": slidesID, "title": "Q4 plan", "body": "Ship Drive\nShip Docs"})
	if err != nil || !strings.Contains(out, "added a slide to Pitch") {
		t.Errorf("add: %q %v", out, err)
	}
	has(t, "add", f.bodies[slidesBatch], `"predefinedLayout":"TITLE_AND_BODY"`, `"type":"TITLE"`, `"type":"BODY"`, `"text":"Q4 plan"`, `"text":"Ship Drive\nShip Docs"`)

	// A title alone sends no empty text, which Slides refuses.
	if _, err := runTool(t, g, ctx, "google_slides_add", map[string]any{"file": slidesID, "title": "Only"}); err != nil || strings.Count(f.bodies[slidesBatch], "insertText") != 1 {
		t.Errorf("title only: %v\n%s", err, f.bodies[slidesBatch])
	}
	if _, err := runTool(t, g, ctx, "google_slides_add", map[string]any{"file": slidesID}); err == nil {
		t.Error("an empty slide was added")
	}
	if _, err := runTool(t, g, ctx, "google_slides_add", map[string]any{"file": secretDoc, "title": "x"}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
}

func TestSheets(t *testing.T) {
	f, g, ctx := writable(t, "")
	f.write = func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/values/"):
			w.Write([]byte(`{"range":"Costs!A1:B2","values":[["item","cost"],["rent, office","5"]]}`))
		case r.Method == http.MethodGet:
			w.Write([]byte(`{"sheets":[{"properties":{"title":"Parties","gridProperties":{"rowCount":100,"columnCount":26}}},{"properties":{"title":"Costs","gridProperties":{"rowCount":40,"columnCount":5}}}]}`))
		case strings.HasSuffix(r.URL.Path, ":append"):
			w.Write([]byte(`{"updates":{"updatedRange":"Costs!A3:B3","updatedCells":2}}`))
		default:
			w.Write([]byte(`{"updatedRange":"Costs!A1:B1","updatedCells":2}`))
		}
	}

	out, err := runTool(t, g, ctx, "google_sheets_read", map[string]any{"file": sheetInside})
	if err != nil || !strings.Contains(out, "Parties — 100 rows × 26 columns") || !strings.Contains(out, "Costs — 40 rows × 5 columns") {
		t.Errorf("tabs: %q %v", out, err)
	}
	out, err = runTool(t, g, ctx, "google_sheets_read", map[string]any{"file": sheetInside, "range": "Costs!A1:B2"})
	if err != nil || !strings.HasSuffix(out, "item,cost\n\"rent, office\",5\n") {
		t.Errorf("range: %q %v", out, err)
	}
	// Google refuses a GET that carries a body.
	if f.calls[sheetValues+"Costs!A1:B2"] != 1 || f.bodies[sheetValues+"Costs!A1:B2"] != "GET \n" {
		t.Errorf("range request: %v %q", f.calls, f.bodies[sheetValues+"Costs!A1:B2"])
	}

	rows := []any{[]any{"rent", 5}}
	out, err = runTool(t, g, ctx, "google_sheets_write", map[string]any{"file": sheetInside, "range": "Costs!A1", "values": rows})
	if err != nil || !strings.Contains(out, "wrote 2 cells at Costs!A1:B1") {
		t.Errorf("write: %q %v", out, err)
	}
	has(t, "write", f.bodies[sheetValues+"Costs!A1"], "PUT application/json", `{"values":[["rent",5]]}`)
	has(t, "write query", f.queries[sheetValues+"Costs!A1"], "valueInputOption=USER_ENTERED")

	out, err = runTool(t, g, ctx, "google_sheets_append", map[string]any{"file": sheetInside, "range": "Costs", "values": rows})
	if err != nil || !strings.Contains(out, "added 2 cells at Costs!A3:B3") {
		t.Errorf("append: %q %v", out, err)
	}
	has(t, "append", f.bodies[sheetValues+"Costs:append"], "POST application/json", `{"values":[["rent",5]]}`)
	has(t, "append query", f.queries[sheetValues+"Costs:append"], "valueInputOption=USER_ENTERED", "insertDataOption=INSERT_ROWS")

	before := len(f.bodies)
	for _, tool := range []string{"google_sheets_read", "google_sheets_write", "google_sheets_append"} {
		if _, err := runTool(t, g, ctx, tool, map[string]any{"file": secretDoc, "range": "A1", "values": rows}); !tools.IsRefusal(err) {
			t.Errorf("%s, outside: %v", tool, err)
		}
		if _, err := runTool(t, g, ctx, tool, map[string]any{"file": docInside, "range": "A1", "values": rows}); err == nil || !strings.Contains(err.Error(), "not a Google Sheet") {
			t.Errorf("%s on a Doc: %v", tool, err)
		}
	}
	if _, err := runTool(t, g, ctx, "google_sheets_write", map[string]any{"file": sheetInside, "range": "A1", "values": []any{}}); err == nil {
		t.Error("no rows were written")
	}
	if _, err := runTool(t, g, ctx, "google_sheets_write", map[string]any{"file": sheetInside, "values": rows}); err == nil {
		t.Error("a write with no range was sent")
	}
	if len(f.bodies) != before {
		t.Errorf("a refused call reached Sheets: %v", f.calls)
	}
}

// A sign-in from before valetkey asked to write cannot write; the answer says what to do.
func TestWriteWithAReadOnlySignIn(t *testing.T) {
	f, g, ctx := writable(t, "")
	f.write = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"code":403,"message":"Request had insufficient authentication scopes.","status":"PERMISSION_DENIED"}}`, http.StatusForbidden)
	}
	_, err := runTool(t, g, ctx, "google_docs_append", map[string]any{"file": docInside, "text": "x"})
	if err == nil || !strings.Contains(err.Error(), "sign in again at https://valet.example.com/connect/google") {
		t.Errorf("got %v", err)
	}
}

func TestCopy(t *testing.T) {
	const deck = "deckpptx000000000000000000000000000000000001"
	f, g := newFake(t)
	tr := tree()
	tr[deck] = map[string]any{"id": deck, "name": "Kick Off.pptx", "parents": []string{folderA},
		"mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation"}
	driveTree(f, tr, map[string]int{})
	f.write = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"id":"newcopy0000000000000000000000000000000000001","name":"Blueprint Skin","mimeType":"` + mimeDoc + `"}`))
	}
	ctx := scoped(folderA)
	path := "/drive/files/" + docInside + "/copy"

	out, err := runTool(t, g, ctx, "google_drive_copy", map[string]any{"file": docInside, "folder": subFolder, "name": " Blueprint Skin "})
	if err != nil || !strings.HasPrefix(out, "copied to Blueprint Skin — ") {
		t.Errorf("copy: %q %v", out, err)
	}
	has(t, "copy", f.bodies[path], "POST application/json", `"name":"Blueprint Skin"`, `"parents":["`+subFolder+`"]`)
	has(t, "copy query", f.queries[path], "supportsAllDrives=true")
	if strings.Contains(f.bodies[path], "mimeType") {
		t.Errorf("a Google file was asked to change type: %s", f.bodies[path])
	}

	// An Office file is copied as the Google type the editing tools work on.
	if _, err := runTool(t, g, ctx, "google_drive_copy", map[string]any{"file": deck, "folder": folderA}); err != nil {
		t.Errorf("copy a pptx: %v", err)
	}
	has(t, "pptx copy", f.bodies["/drive/files/"+deck+"/copy"], `"mimeType":"`+mimeSlides+`"`)
	if strings.Contains(f.bodies["/drive/files/"+deck+"/copy"], `"name"`) {
		t.Error("a copy without a name sent one")
	}

	// A token for the whole Drive may leave the folder out; Drive then keeps the copy beside the original.
	if _, err := runTool(t, g, scoped(wholeDrive), "google_drive_copy", map[string]any{"file": docInside}); err != nil {
		t.Errorf("copy beside the original: %v", err)
	}
	if strings.Contains(f.bodies[path], "parents") {
		t.Errorf("no folder was given, but one was sent: %s", f.bodies[path])
	}

	f.calls = map[string]int{}
	for name, args := range map[string]map[string]any{
		"a file from outside":    {"file": secretDoc, "folder": folderA},
		"to a folder outside":    {"file": docInside, "folder": folderB},
		"through a shortcut out": {"file": linkOut, "folder": folderA},
		"without a folder":       {"file": docInside},
	} {
		if _, err := runTool(t, g, ctx, "google_drive_copy", args); !tools.IsRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := runTool(t, g, ctx, "google_drive_copy", map[string]any{"file": subFolder, "folder": folderA}); err == nil || tools.IsRefusal(err) {
		t.Errorf("copying a folder: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_drive_copy", map[string]any{"file": docInside, "folder": sheetInside}); err == nil {
		t.Error("copied into a file")
	}
	for p, n := range f.calls {
		if strings.HasSuffix(p, "/copy") && n > 0 {
			t.Errorf("a refused call reached %s", p)
		}
	}
}

const deck = `{"revisionId":"rev7","slides":[
	{"objectId":"s1","pageElements":[{"shape":{"text":{"textElements":[{"textRun":{"content":"Kick Off\n"}}]}}},{"shape":{}}]},
	{"objectId":"s2","pageElements":[{"shape":{"text":{"textElements":[{"paragraphMarker":{}},{"textRun":{"content":"Agenda"}},{"textRun":{"content":" today\n"}}]}}},
		{"table":{"tableRows":[{"tableCells":[{"text":{"textElements":[{"textRun":{"content":"Scope\n"}}]}},{"text":{"textElements":[{"textRun":{"content":"10 items\n"}}]}}]}]}}]},
	{"objectId":"s3"}]}`

func slidesFake(t *testing.T) (*fake, *Google, context.Context) {
	f, g, ctx := writable(t, "")
	f.write = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(deck))
			return
		}
		w.Write([]byte(`{}`))
	}
	return f, g, ctx
}

func TestSlidesRead(t *testing.T) {
	f, g, ctx := slidesFake(t)
	out, err := runTool(t, g, ctx, "google_slides_read", map[string]any{"file": slidesID})
	if err != nil || !strings.HasPrefix(out, "Pitch — ") {
		t.Errorf("read: %q %v", out, err)
	}
	has(t, "read", out, "3 slides", "Slide 1\nKick Off\n", "Slide 2\nAgenda today\nScope | 10 items\n", "Slide 3\n(no text)")
	has(t, "read query", f.queries["/slides/presentations/"+slidesID], "fields=")
	if _, err := runTool(t, g, ctx, "google_slides_read", map[string]any{"file": secretDoc}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_slides_read", map[string]any{"file": docInside}); err == nil || tools.IsRefusal(err) {
		t.Errorf("a Doc: %v", err)
	}
}

func TestSlidesArrange(t *testing.T) {
	f, g, ctx := slidesFake(t)
	run := func(args map[string]any) (string, error) {
		args["file"] = slidesID
		return runTool(t, g, ctx, "google_slides_arrange", args)
	}
	for _, c := range []struct {
		args       map[string]any
		out, sends string
	}{
		{map[string]any{"action": "duplicate", "slide": 2}, "duplicated slide 2 of Pitch; the copy is slide 3", `"duplicateObject":{"objectId":"s2"}`},
		{map[string]any{"action": "delete", "slide": 3}, "deleted slide 3 of Pitch", `"deleteObject":{"objectId":"s3"}`},
		{map[string]any{"action": "move", "slide": 1, "to": 3}, "moved slide 1 of Pitch to position 3", `"updateSlidesPosition":{"insertionIndex":3,"slideObjectIds":["s1"]}`},
		{map[string]any{"action": "move", "slide": 3, "to": 1}, "moved slide 3 of Pitch to position 1", `"updateSlidesPosition":{"insertionIndex":0,"slideObjectIds":["s3"]}`},
	} {
		out, err := run(c.args)
		if err != nil || !strings.HasPrefix(out, c.out) {
			t.Errorf("%v: %q %v", c.args, out, err)
		}
		// The revision pins the slide numbers: a deck that changed since they were read is refused by Slides.
		has(t, fmt.Sprint(c.args), f.bodies[slidesBatch], "POST application/json", c.sends, `"writeControl":{"requiredRevisionId":"rev7"}`)
	}

	f.calls = map[string]int{}
	for name, args := range map[string]map[string]any{
		"a slide past the end":   {"action": "delete", "slide": 4},
		"slide zero":             {"action": "delete", "slide": 0},
		"an unknown action":      {"action": "shuffle", "slide": 1},
		"a move with no target":  {"action": "move", "slide": 1},
		"a move to where it is":  {"action": "move", "slide": 2, "to": 2},
		"a move past the end":    {"action": "move", "slide": 1, "to": 4},
		"a target on a non-move": {"action": "delete", "slide": 1, "to": 2},
	} {
		if _, err := run(args); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if _, err := runTool(t, g, ctx, "google_slides_arrange", map[string]any{"file": secretDoc, "action": "delete", "slide": 1}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if f.calls[slidesBatch] != 0 {
		t.Error("a refused call reached Slides")
	}
}

func TestSheetsRows(t *testing.T) {
	const batch = "/sheets/spreadsheets/" + sheetInside + ":batchUpdate"
	f, g, ctx := writable(t, "")
	f.write = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Write([]byte(`{"sheets":[{"properties":{"sheetId":0,"title":"Parties"}},{"properties":{"sheetId":77,"title":"Costs"}}]}`))
			return
		}
		w.Write([]byte(`{}`))
	}
	run := func(args map[string]any) (string, error) {
		args["file"] = sheetInside
		return runTool(t, g, ctx, "google_sheets_rows", args)
	}
	for _, c := range []struct {
		args       map[string]any
		out, sends string
	}{
		{map[string]any{"action": "insert", "tab": "Costs", "row": 5, "count": 2}, "inserted 2 rows at row 5 of Costs in Register",
			`"insertDimension":{"inheritFromBefore":true,"range":{"dimension":"ROWS","endIndex":6,"sheetId":77,"startIndex":4}}`},
		// There is no row above the first to take a format from, and Sheets refuses to be asked.
		{map[string]any{"action": "insert", "tab": "Parties", "row": 1}, "inserted 1 rows at row 1 of Parties in Register",
			`"insertDimension":{"inheritFromBefore":false,"range":{"dimension":"ROWS","endIndex":1,"sheetId":0,"startIndex":0}}`},
		{map[string]any{"action": "delete", "tab": "Costs", "row": 5}, "deleted 1 rows from row 5 of Costs in Register",
			`"deleteDimension":{"range":{"dimension":"ROWS","endIndex":5,"sheetId":77,"startIndex":4}}`},
	} {
		out, err := run(c.args)
		if err != nil || !strings.HasPrefix(out, c.out) {
			t.Errorf("%v: %q %v", c.args, out, err)
		}
		has(t, fmt.Sprint(c.args), f.bodies[batch], "POST application/json", c.sends)
	}

	f.calls = map[string]int{}
	for name, args := range map[string]map[string]any{
		"an unknown action": {"action": "hide", "tab": "Costs", "row": 1},
		"row zero":          {"action": "insert", "tab": "Costs", "row": 0},
		"too many rows":     {"action": "insert", "tab": "Costs", "row": 1, "count": 1001},
		"a negative count":  {"action": "delete", "tab": "Costs", "row": 1, "count": -1},
		"no tab":            {"action": "insert", "row": 1},
	} {
		if _, err := run(args); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if _, err := run(map[string]any{"action": "insert", "tab": "Cost", "row": 1}); err == nil || !strings.Contains(err.Error(), "Parties, Costs") {
		t.Errorf("an unknown tab: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_sheets_rows", map[string]any{"file": secretDoc, "action": "insert", "tab": "Costs", "row": 1}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	if f.calls[batch] != 0 {
		t.Error("a refused call reached Sheets")
	}
}

func TestBatchUpdate(t *testing.T) {
	const sheetBatch = "/sheets/spreadsheets/" + sheetInside + ":batchUpdate"
	f, g, ctx := writable(t, `{"replies":[{"addSheet":{"properties":{"sheetId":9}}}]}`)
	requests := []any{map[string]any{"updateTextStyle": map[string]any{"fields": "bold"}}}
	for file, path := range map[string]string{docInside: docBatch, slidesID: slidesBatch, sheetInside: sheetBatch} {
		out, err := runTool(t, g, ctx, "google_batch_update", map[string]any{"file": file, "requests": requests})
		if err != nil || !strings.Contains(out, `"sheetId":9`) {
			t.Errorf("%s: %q %v", path, out, err)
		}
		// The requests go on as they came, wrapped in nothing but the list.
		has(t, path, f.bodies[path], "POST application/json", `{"requests":[{"updateTextStyle":{"fields":"bold"}}]}`)
	}

	f.calls = map[string]int{}
	for name, args := range map[string]map[string]any{
		// Each of these reads or links another file or source, or changes who may edit, which a file's scope does not cover.
		"a chart from another sheet": {"file": slidesID, "requests": []any{map[string]any{"createSheetsChart": map[string]any{}}}},
		"a chart refresh":            {"file": slidesID, "requests": []any{map[string]any{"refreshSheetsChart": map[string]any{}}}},
		"an outside data source":     {"file": sheetInside, "requests": []any{map[string]any{"addDataSource": map[string]any{}}}},
		"a protected range":          {"file": sheetInside, "requests": []any{map[string]any{"addProtectedRange": map[string]any{}}}},
		"one bad request of two":     {"file": sheetInside, "requests": []any{requests[0], map[string]any{"updateProtectedRange": map[string]any{}}}},
	} {
		if _, err := runTool(t, g, ctx, "google_batch_update", args); !tools.IsRefusal(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, args := range map[string]map[string]any{
		"no requests":            {"file": docInside, "requests": []any{}},
		"a request with no name": {"file": docInside, "requests": []any{map[string]any{}}},
		"a file with no API":     {"file": textInside, "requests": requests},
	} {
		if _, err := runTool(t, g, ctx, "google_batch_update", args); err == nil {
			t.Errorf("%s was sent", name)
		}
	}
	if _, err := runTool(t, g, ctx, "google_batch_update", map[string]any{"file": secretDoc, "requests": requests}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
	for p, n := range f.calls {
		if strings.HasSuffix(p, ":batchUpdate") && n > 0 {
			t.Errorf("a refused call reached %s", p)
		}
	}
}

func TestStructureRead(t *testing.T) {
	f, g, ctx := writable(t, `{"title":"raw"}`)
	for file, path := range map[string]string{docInside: "/docs/documents/" + docInside, slidesID: "/slides/presentations/" + slidesID, sheetInside: "/sheets/spreadsheets/" + sheetInside} {
		out, err := runTool(t, g, ctx, "google_structure_read", map[string]any{"file": file, "fields": "title"})
		if err != nil || !strings.HasSuffix(out, `{"title":"raw"}`) {
			t.Errorf("%s: %q %v", path, out, err)
		}
		has(t, path, f.queries[path], "fields=title")
		if f.bodies[path] != "GET \n" {
			t.Errorf("%s: %q", path, f.bodies[path])
		}
	}
	// Every tab of a Doc is part of its structure.
	has(t, "a Doc", f.queries["/docs/documents/"+docInside], "includeTabsContent=true")

	f.write = func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"x":"` + strings.Repeat("a", maxStructure) + `"}`))
	}
	if _, err := runTool(t, g, ctx, "google_structure_read", map[string]any{"file": docInside}); err == nil || !strings.Contains(err.Error(), "fields") {
		t.Errorf("an answer too large to hand on: %v", err)
	}
	if _, err := runTool(t, g, ctx, "google_structure_read", map[string]any{"file": textInside}); err == nil {
		t.Error("a file with no API was read")
	}
	if _, err := runTool(t, g, ctx, "google_structure_read", map[string]any{"file": secretDoc}); !tools.IsRefusal(err) {
		t.Errorf("outside: %v", err)
	}
}
