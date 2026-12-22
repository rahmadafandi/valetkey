package google

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

const maxWrite = 1 << 20 // the most text one write call may send

// created is what google_drive_create makes: the Google type, and the type of
// the content Drive converts into it, when it takes any.
var created = map[string]struct{ mime, content string }{
	"doc":    {mimeDoc, "text/markdown"},
	"sheet":  {mimeSheet, "text/csv"},
	"slides": {mimeSlides, ""},
	"folder": {mimeFolder, ""},
}

var rowsSchema = map[string]any{
	"type": "array", "description": "rows of cells, such as [[\"rent\", 5], [\"power\", 2]]; a cell starting with = is a formula",
	"items": map[string]any{"type": "array", "items": map[string]any{}},
}

func (g *Google) writeTools() []tools.Tool {
	file := func(kind string) map[string]any { return tools.Str(kind + " ID or link") }
	find := map[string]any{
		"find":    tools.Str("the exact text to replace"),
		"replace": tools.Str("the text to put in its place; empty removes it"),
	}
	replace := func(kind string) map[string]any {
		return tools.Object(map[string]any{"file": file(kind), "find": find["find"], "replace": find["replace"]}, "file", "find", "replace")
	}
	const replaceHelp = " MUTATING. The match is exact and case-sensitive and cannot span paragraphs; read the file first and quote " +
		"enough of it to match only what you mean. Answers with how many were replaced."
	all := []tools.Tool{
		{
			Name: "google_drive_create",
			Description: "Create a Google Doc, Sheet, Slides presentation or folder. MUTATING. A doc takes markdown as content and a sheet takes CSV; " +
				"slides and folders start empty. A token limited to folders needs folder, within its scope.",
			Schema: tools.Object(map[string]any{
				"type":    tools.Str("doc, sheet, slides or folder"),
				"name":    tools.Str("the title"),
				"folder":  tools.Str("folder ID or link to create it in; without it, the top of My Drive"),
				"content": tools.Str("markdown for a doc, CSV for a sheet"),
			}, "type", "name"),
			Timeout: 60 * time.Second,
			Run:     g.create,
		},
		{
			Name:        "google_drive_move",
			Description: "Move a file or folder to another folder, rename it, or both. MUTATING. Give folder, name, or both.",
			Schema: tools.Object(map[string]any{
				"file":   file("file or folder"),
				"folder": tools.Str("folder ID or link to move it into"),
				"name":   tools.Str("its new name"),
			}, "file"),
			Run: g.move,
		},
		{
			Name: "google_drive_copy",
			Description: "Copy a file, formatting and all, for example a template to fill in afterwards. MUTATING. A Word, Excel or PowerPoint file " +
				"is copied as a Google Doc, Sheet or Slides presentation, so the editing tools work on the copy. A folder cannot be copied. " +
				"A token limited to folders needs folder, within its scope.",
			Schema: tools.Object(map[string]any{
				"file":   file("file"),
				"folder": tools.Str("folder ID or link to put the copy in; without it, beside the original"),
				"name":   tools.Str("the copy's name; without it, Drive names it \"Copy of …\""),
			}, "file"),
			Timeout: 60 * time.Second,
			Run:     g.copy,
		},
		{
			Name:        "google_drive_trash",
			Description: "Move a file or folder to the trash. MUTATING. A folder takes everything in it along. The owner can restore it from the trash for 30 days.",
			Schema:      tools.Object(map[string]any{"file": file("file or folder")}, "file"),
			Run:         g.trash,
		},
		{
			Name:        "google_docs_append",
			Description: "Add text as new paragraphs at the end of a Google Doc. MUTATING. The text goes in as plain text: markdown is not turned into formatting.",
			Schema: tools.Object(map[string]any{
				"file": file("Google Doc"),
				"text": tools.Str("plain text to add; a line break starts a new paragraph"),
			}, "file", "text"),
			Run: g.docsAppend,
		},
		{
			Name:        "google_docs_replace",
			Description: "Replace every occurrence of a piece of text in a Google Doc." + replaceHelp,
			Schema:      replace("Google Doc"),
			Run: func(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
				return g.replace(ctx, c, raw, "google_docs_replace", mimeDoc, g.DocsBase+"/documents/")
			},
		},
		{
			Name: "google_docs_insert",
			Description: "Insert text as new paragraphs after one paragraph of a Google Doc. MUTATING. after is text of the paragraph to follow, " +
				"a heading or a table cell included; it must single out one paragraph. The text goes in as plain text, in the style given.",
			Schema: tools.Object(map[string]any{
				"file":  file("Google Doc"),
				"tab":   tools.Str(tabHelp),
				"after": tools.Str("text of the paragraph the new text should follow: all of it, or enough to match only that one"),
				"text":  tools.Str("plain text to insert; a line break starts a new paragraph"),
				"style": tools.Str("normal (the default), title, or heading 1 to heading 6; every inserted paragraph gets it"),
			}, "file", "after", "text"),
			Run: g.docsInsert,
		},
		{
			Name: "google_docs_delete_section",
			Description: "Delete one section of a Google Doc: a heading and everything under it, up to the next heading of the same level or above. " +
				"MUTATING. Its sub-sections, tables and images go with it. The Doc's version history can bring it back.",
			Schema: tools.Object(map[string]any{
				"file":    file("Google Doc"),
				"tab":     tools.Str(tabHelp),
				"heading": tools.Str("the section's heading: all of it, or enough to match only that one"),
			}, "file", "heading"),
			Run: g.docsDeleteSection,
		},
		{
			Name: "google_docs_table_row",
			Description: "Insert a row below one row of a table in a Google Doc, or delete that row. MUTATING. find is text that only that row holds. " +
				"An inserted row keeps the table's layout and takes cells as its text, left to right.",
			Schema: tools.Object(map[string]any{
				"file":   file("Google Doc"),
				"tab":    tools.Str(tabHelp),
				"find":   tools.Str("text that only the row you mean holds"),
				"action": tools.Str("insert or delete"),
				"cells":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "for an insert: the new row's cells, left to right; leave out for an empty row"},
			}, "file", "find", "action"),
			Run: g.docsTableRow,
		},
		{
			Name:        "google_sheets_write",
			Description: "Write cells in a Google Sheet, starting at the top-left cell of range. MUTATING: it overwrites what those cells hold.",
			Schema: tools.Object(map[string]any{
				"file":   file("Google Sheet"),
				"range":  tools.Str(`where to start, as a tab and cell such as "Costs!A1"`),
				"values": rowsSchema,
			}, "file", "range", "values"),
			Run: func(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
				return g.sheetsWrite(ctx, c, raw, "google_sheets_write", false)
			},
		},
		{
			Name:        "google_sheets_append",
			Description: "Add rows after the last row of a table in a Google Sheet. MUTATING. Existing rows are left as they are.",
			Schema: tools.Object(map[string]any{
				"file":   file("Google Sheet"),
				"range":  tools.Str(`the tab holding the table, such as "Costs"`),
				"values": rowsSchema,
			}, "file", "range", "values"),
			Run: func(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
				return g.sheetsWrite(ctx, c, raw, "google_sheets_append", true)
			},
		},
		{
			Name: "google_sheets_rows",
			Description: "Insert empty rows into a tab of a Google Sheet, or delete rows from it. MUTATING. Inserted rows go in at row and push " +
				"that row down; they take the format of the row above, but not its values or formulas. Deleted rows take their cells with them.",
			Schema: tools.Object(map[string]any{
				"file":   file("Google Sheet"),
				"tab":    tools.Str("the tab's name"),
				"action": tools.Str("insert or delete"),
				"row":    tools.Int("the first row, counting from 1"),
				"count":  tools.Int("how many rows, 1 to 1000; default 1"),
			}, "file", "tab", "action", "row"),
			Run: g.sheetsRows,
		},
		{
			Name:        "google_slides_add",
			Description: "Add a slide with a title and body text at the end of a Google Slides presentation. MUTATING. The text goes in as plain text.",
			Schema: tools.Object(map[string]any{
				"file":  file("Google Slides"),
				"title": tools.Str("the slide's title"),
				"body":  tools.Str("the slide's body; a line break starts a new paragraph"),
			}, "file"),
			Run: g.slidesAdd,
		},
		{
			Name:        "google_slides_replace",
			Description: "Replace every occurrence of a piece of text in a Google Slides presentation." + replaceHelp,
			Schema:      replace("Google Slides"),
			Run: func(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
				return g.replace(ctx, c, raw, "google_slides_replace", mimeSlides, g.SlidesBase+"/presentations/")
			},
		},
		{
			Name: "google_slides_arrange",
			Description: "Duplicate, delete or move one slide of a Google Slides presentation. MUTATING. A duplicate keeps the slide's design and " +
				"lands right after it. Slides are counted from 1; read the numbers with google_slides_read first, and again after each change, " +
				"since every change renumbers the slides after it.",
			Schema: tools.Object(map[string]any{
				"file":   file("Google Slides"),
				"action": tools.Str("duplicate, delete or move"),
				"slide":  tools.Int("the slide's number, counting from 1"),
				"to":     tools.Int("for a move: the position the slide should end up at"),
			}, "file", "action", "slide"),
			Run: g.slidesArrange,
		},
		{
			Name: "google_batch_update",
			Description: "Send batchUpdate requests to a Google Doc, Sheet or Slides presentation, for a change no other tool here makes: text and " +
				"paragraph formatting, lists, link targets, renaming a sheet tab, and the like. MUTATING, and nothing checks the requests but Google: " +
				"prefer the narrower tools when one fits. requests is the list the Docs, Sheets or Slides API takes, as that API documents it; " +
				"read positions and object IDs with google_structure_read first. In a Doc with tabs, name the tabId in every location and range. " +
				"Requests that reach another file or source, or change who may edit, are refused. Answers with the API's replies.",
			Schema: tools.Object(map[string]any{
				"file":     file("Google Doc, Sheet or Slides"),
				"requests": map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "the requests, in the order to apply them; all take effect or none"},
			}, "file", "requests"),
			Timeout: 60 * time.Second,
			Run:     g.batchUpdate,
		},
	}
	for i := range all {
		all[i].Destructive = true
	}
	return all
}

func tooLong(tool, s string) error {
	if len(s) > maxWrite {
		return fmt.Errorf("%s: the text is larger than %d MiB", tool, maxWrite>>20)
	}
	return nil
}

func kindOf(mime string) string {
	if k := typeNames[mime]; k != "" {
		return k
	}
	return mime
}

// item is the file or folder a write tool was pointed at, once the token's
// scope allows it. A shortcut stands for the file it points at. A mime that is
// not empty is the type it must have.
func (g *Google) item(ctx context.Context, c tools.Creds, tool, file, mime string) (meta, error) {
	id, err := fileID(file)
	if err != nil {
		return meta{}, fmt.Errorf("%s: %w", tool, err)
	}
	w := newWalk(0)
	if err := g.require(ctx, c, tool, id, w); err != nil {
		return meta{}, err
	}
	m, err := g.target(ctx, c, id, w)
	if err != nil {
		return meta{}, err
	}
	if mime != "" && m.MimeType != mime {
		return meta{}, fmt.Errorf("%s: %s is a %s, not a %s", tool, m.Name, kindOf(m.MimeType), kindOf(mime))
	}
	return m, nil
}

// send calls a Google API with body as JSON and decodes the answer into out; either may be nil.
func (g *Google) send(ctx context.Context, c tools.Creds, method, to string, body, out any) error {
	u, err := url.Parse(to)
	if err != nil {
		return err
	}
	var raw []byte
	contentType := ""
	if body != nil { // a read has none, and Google refuses a GET that carries one
		raw, _ = json.Marshal(body)
		contentType = "application/json"
	}
	answer, err := g.call(ctx, c, method, to, u.Path, contentType, raw, maxMeta)
	if err != nil || out == nil {
		return err
	}
	if json.Unmarshal(answer, out) != nil {
		return fmt.Errorf("google: unreadable answer to %s", u.Path)
	}
	return nil
}

func (g *Google) create(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_drive_create"
	var a struct{ Type, Name, Folder, Content string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	kind, ok := created[a.Type]
	a.Name = strings.TrimSpace(a.Name)
	switch {
	case !ok:
		return "", fmt.Errorf("%s: type must be doc, sheet, slides or folder", tool)
	case a.Name == "":
		return "", errors.New(tool + ": name is required")
	case a.Content != "" && kind.content == "":
		return "", fmt.Errorf("%s: a %s starts empty; leave content out", tool, a.Type)
	}
	if err := tooLong(tool, a.Content); err != nil {
		return "", err
	}
	file := map[string]any{"name": a.Name, "mimeType": kind.mime}
	if a.Folder != "" {
		parent, err := g.item(ctx, c, tool, a.Folder, mimeFolder)
		if err != nil {
			return "", err
		}
		file["parents"] = []string{parent.ID}
	} else if s, limited := tools.ScopeOf(ctx); limited {
		if allowed, _ := s.([]string); !slices.Contains(allowed, wholeDrive) {
			return "", tools.Refuse("%s: this token reaches only the folders its scope lists; name one of them, or a folder under one, as folder", tool)
		}
	}
	q := url.Values{"supportsAllDrives": {"true"}, "fields": {metaFields}}
	var m meta
	if a.Content == "" {
		if err := g.send(ctx, c, http.MethodPost, g.APIBase+"/files?"+q.Encode(), file, &m); err != nil {
			return "", err
		}
		return "created " + line(m), nil
	}

	// Drive turns the content into the Google type as it stores it.
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	head, _ := json.Marshal(file)
	for _, part := range []struct {
		ctype string
		data  []byte
	}{{"application/json; charset=UTF-8", head}, {kind.content + "; charset=UTF-8", []byte(a.Content)}} {
		p, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {part.ctype}})
		if err != nil {
			return "", err
		}
		p.Write(part.data)
	}
	mw.Close()
	q.Set("uploadType", "multipart")
	out, err := g.call(ctx, c, http.MethodPost, g.UploadBase+"/files?"+q.Encode(), "/upload/files",
		"multipart/related; boundary="+mw.Boundary(), body.Bytes(), maxMeta)
	if err != nil {
		return "", err
	}
	if json.Unmarshal(out, &m) != nil {
		return "", errors.New("google: unreadable answer to /upload/files")
	}
	return "created " + line(m), nil
}

// patch changes one file's own record in Drive.
func (g *Google) patch(ctx context.Context, c tools.Creds, id string, q url.Values, change map[string]any) (meta, error) {
	q.Set("supportsAllDrives", "true")
	q.Set("fields", metaFields)
	var m meta
	return m, g.send(ctx, c, http.MethodPatch, g.APIBase+"/files/"+url.PathEscape(id)+"?"+q.Encode(), change, &m)
}

func (g *Google) move(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_drive_move"
	var a struct{ File, Folder, Name string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	a.Name = strings.TrimSpace(a.Name)
	if a.Folder == "" && a.Name == "" {
		return "", errors.New(tool + ": give folder, name, or both")
	}
	m, err := g.item(ctx, c, tool, a.File, "")
	if err != nil {
		return "", err
	}
	q, change := url.Values{}, map[string]any{}
	if a.Name != "" {
		change["name"] = a.Name
	}
	if a.Folder != "" {
		to, err := g.item(ctx, c, tool, a.Folder, mimeFolder)
		if err != nil {
			return "", err
		}
		if !slices.Contains(m.Parents, to.ID) {
			q.Set("addParents", to.ID)
			if len(m.Parents) > 0 {
				q.Set("removeParents", strings.Join(m.Parents, ","))
			}
		}
	}
	out, err := g.patch(ctx, c, m.ID, q, change)
	if err != nil {
		return "", err
	}
	return "moved " + line(out), nil
}

// converted maps an Office file's type to the Google type a copy of it becomes.
var converted = map[string]string{
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   mimeDoc,
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         mimeSheet,
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": mimeSlides,
}

func (g *Google) copy(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_drive_copy"
	var a struct{ File, Folder, Name string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, "")
	if err != nil {
		return "", err
	}
	if m.MimeType == mimeFolder {
		return "", fmt.Errorf("%s: %s is a folder, and Drive cannot copy a folder", tool, m.Name)
	}
	file := map[string]any{}
	if name := strings.TrimSpace(a.Name); name != "" {
		file["name"] = name
	}
	if to, ok := converted[m.MimeType]; ok {
		file["mimeType"] = to
	}
	if a.Folder != "" {
		parent, err := g.item(ctx, c, tool, a.Folder, mimeFolder)
		if err != nil {
			return "", err
		}
		file["parents"] = []string{parent.ID}
	} else if s, limited := tools.ScopeOf(ctx); limited {
		if allowed, _ := s.([]string); !slices.Contains(allowed, wholeDrive) {
			return "", tools.Refuse("%s: this token reaches only the folders its scope lists; name one of them, or a folder under one, as folder", tool)
		}
	}
	q := url.Values{"supportsAllDrives": {"true"}, "fields": {metaFields}}
	var out meta
	if err := g.send(ctx, c, http.MethodPost, g.APIBase+"/files/"+url.PathEscape(m.ID)+"/copy?"+q.Encode(), file, &out); err != nil {
		return "", err
	}
	return "copied to " + line(out), nil
}

func (g *Google) trash(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	var a struct{ File string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, "google_drive_trash", a.File, "")
	if err != nil {
		return "", err
	}
	if _, err := g.patch(ctx, c, m.ID, url.Values{}, map[string]any{"trashed": true}); err != nil {
		return "", err
	}
	return "moved to the trash: " + line(m), nil
}

func (g *Google) docsAppend(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_docs_append"
	var a struct{ File, Text string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Text == "" {
		return "", errors.New(tool + ": text is required")
	}
	if err := tooLong(tool, a.Text); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeDoc)
	if err != nil {
		return "", err
	}
	// The end of the body is the end of its last paragraph, so start a new one.
	insert := map[string]any{"insertText": map[string]any{"endOfSegmentLocation": map[string]any{}, "text": "\n" + a.Text}}
	err = g.send(ctx, c, http.MethodPost, g.DocsBase+"/documents/"+url.PathEscape(m.ID)+":batchUpdate", map[string]any{"requests": []any{insert}}, nil)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("added %d characters to the end of %s (id %s) — %s", len([]rune(a.Text)), m.Name, m.ID, m.WebViewLink), nil
}

// replace is the same request in Docs and in Slides.
func (g *Google) replace(ctx context.Context, c tools.Creds, raw json.RawMessage, tool, mime, base string) (string, error) {
	var a struct{ File, Find, Replace string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Find == "" {
		return "", errors.New(tool + ": find is required")
	}
	if err := tooLong(tool, a.Replace); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mime)
	if err != nil {
		return "", err
	}
	var r struct {
		Replies []struct {
			ReplaceAllText struct {
				OccurrencesChanged int `json:"occurrencesChanged"`
			} `json:"replaceAllText"`
		} `json:"replies"`
	}
	request := map[string]any{"replaceAllText": map[string]any{
		"containsText": map[string]any{"text": a.Find, "matchCase": true}, "replaceText": a.Replace,
	}}
	if err := g.send(ctx, c, http.MethodPost, base+url.PathEscape(m.ID)+":batchUpdate", map[string]any{"requests": []any{request}}, &r); err != nil {
		return "", err
	}
	if len(r.Replies) == 0 || r.Replies[0].ReplaceAllText.OccurrencesChanged == 0 {
		return "", fmt.Errorf("%s: the text was not found in %s, so nothing was changed; the match is exact and case-sensitive", tool, m.Name)
	}
	return fmt.Sprintf("replaced %d occurrences in %s (id %s) — %s", r.Replies[0].ReplaceAllText.OccurrencesChanged, m.Name, m.ID, m.WebViewLink), nil
}

func (g *Google) slidesAdd(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_slides_add"
	var a struct{ File, Title, Body string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Title == "" && a.Body == "" {
		return "", errors.New(tool + ": give title, body, or both")
	}
	if err := tooLong(tool, a.Title+a.Body); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSlides)
	if err != nil {
		return "", err
	}
	// Slides wants the new boxes named up front, so the text can be put in them in the same request.
	var seed [8]byte
	rand.Read(seed[:])
	titleID, bodyID := "vk_t_"+hex.EncodeToString(seed[:]), "vk_b_"+hex.EncodeToString(seed[:])
	box := func(kind, id string) map[string]any {
		return map[string]any{"layoutPlaceholder": map[string]any{"type": kind, "index": 0}, "objectId": id}
	}
	requests := []any{map[string]any{"createSlide": map[string]any{
		"slideLayoutReference":  map[string]any{"predefinedLayout": "TITLE_AND_BODY"},
		"placeholderIdMappings": []any{box("TITLE", titleID), box("BODY", bodyID)},
	}}}
	for id, text := range map[string]string{titleID: a.Title, bodyID: a.Body} {
		if text != "" {
			requests = append(requests, map[string]any{"insertText": map[string]any{"objectId": id, "text": text}})
		}
	}
	err = g.send(ctx, c, http.MethodPost, g.SlidesBase+"/presentations/"+url.PathEscape(m.ID)+":batchUpdate", map[string]any{"requests": requests}, nil)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("added a slide to %s (id %s) — %s", m.Name, m.ID, m.WebViewLink), nil
}

func (g *Google) sheetsRead(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	const tool = "google_sheets_read"
	var a struct{ File, Range string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSheet)
	if err != nil {
		return "", err
	}
	base := g.SheetsBase + "/spreadsheets/" + url.PathEscape(m.ID)
	if a.Range == "" {
		var s struct {
			Sheets []struct {
				Properties struct {
					Title          string `json:"title"`
					GridProperties struct {
						RowCount    int `json:"rowCount"`
						ColumnCount int `json:"columnCount"`
					} `json:"gridProperties"`
				} `json:"properties"`
			} `json:"sheets"`
		}
		q := url.Values{"fields": {"sheets.properties(title,gridProperties(rowCount,columnCount))"}}
		if err := g.send(ctx, c, http.MethodGet, base+"?"+q.Encode(), nil, &s); err != nil {
			return "", err
		}
		out := line(m) + "\n\nTabs; read one by giving its name as range:"
		for _, t := range s.Sheets {
			p := t.Properties
			out += fmt.Sprintf("\n%s — %d rows × %d columns", p.Title, p.GridProperties.RowCount, p.GridProperties.ColumnCount)
		}
		return out, nil
	}
	var v struct {
		Range  string  `json:"range"`
		Values [][]any `json:"values"`
	}
	if err := g.send(ctx, c, http.MethodGet, base+"/values/"+url.PathEscape(a.Range), nil, &v); err != nil {
		return "", err
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	for _, row := range v.Values {
		cells := make([]string, len(row))
		for i, cell := range row {
			cells[i] = fmt.Sprint(cell)
		}
		w.Write(cells)
	}
	w.Flush()
	return fmt.Sprintf("%s\nrange %s\n\n%s", line(m), v.Range, b.String()), nil
}

func (g *Google) sheetsWrite(ctx context.Context, c tools.Creds, raw json.RawMessage, tool string, appendRows bool) (string, error) {
	var a struct {
		File, Range string
		Values      [][]any
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	switch {
	case a.Range == "":
		return "", errors.New(tool + ": range is required")
	case len(a.Values) == 0:
		return "", errors.New(tool + ": values needs at least one row")
	case len(raw) > maxWrite:
		return "", fmt.Errorf("%s: the rows are larger than %d MiB", tool, maxWrite>>20)
	}
	m, err := g.item(ctx, c, tool, a.File, mimeSheet)
	if err != nil {
		return "", err
	}
	// USER_ENTERED reads a cell the way typing it would: numbers, dates and formulas.
	q := url.Values{"valueInputOption": {"USER_ENTERED"}}
	to := g.SheetsBase + "/spreadsheets/" + url.PathEscape(m.ID) + "/values/" + url.PathEscape(a.Range)
	var r, wrapped struct {
		UpdatedRange string `json:"updatedRange"`
		UpdatedCells int    `json:"updatedCells"`
	}
	verb := "wrote"
	if appendRows {
		verb = "added"
		q.Set("insertDataOption", "INSERT_ROWS")
		err = g.send(ctx, c, http.MethodPost, to+":append?"+q.Encode(), map[string]any{"values": a.Values}, &struct {
			Updates any `json:"updates"`
		}{&wrapped})
		r = wrapped
	} else {
		err = g.send(ctx, c, http.MethodPut, to+"?"+q.Encode(), map[string]any{"values": a.Values}, &r)
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %d cells at %s in %s (id %s) — %s", verb, r.UpdatedCells, r.UpdatedRange, m.Name, m.ID, m.WebViewLink), nil
}
