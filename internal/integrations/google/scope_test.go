package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

// IDs of the fake Drive tree:
//
//	My Drive (rootID)
//	├── folderA (allowed in most tests)
//	│   ├── subFolder
//	│   │   └── docInside
//	│   ├── sheetInside, textInside, pdfInside
//	│   ├── linkOut   → secretDoc
//	│   └── linkIn    → docInside
//	└── folderB
//	    └── secretDoc
//	sharedDrive (its own top folder)
//	└── driveFile
//	orphanDoc (shared from someone else: no parents)
const (
	rootID      = "root-0000000"
	folderA     = "folder-A-0001"
	subFolder   = "sub-folder-01"
	docInside   = "doc-inside-01"
	sheetInside = "sheet-inside-1"
	textInside  = "text-inside-01"
	pdfInside   = "pdf-inside-001"
	linkOut     = "link-out-0001"
	linkIn      = "link-in-00001"
	folderB     = "folder-B-0001"
	secretDoc   = "secret-doc-01"
	sharedDrive = "0AShared-Drive1"
	driveFile   = "drive-file-001"
	orphanDoc   = "orphan-doc-001"
)

func tree() map[string]map[string]any {
	file := func(id, name, mime string, parents ...string) map[string]any {
		m := map[string]any{"id": id, "name": name, "mimeType": mime, "modifiedTime": "2026-12-01T03:04:05.000Z",
			"webViewLink": "https://drive.google.com/open?id=" + id}
		if len(parents) > 0 {
			m["parents"] = parents
		}
		return m
	}
	t := map[string]map[string]any{
		rootID:      file(rootID, "My Drive", mimeFolder),
		folderA:     file(folderA, "Legal", mimeFolder, rootID),
		subFolder:   file(subFolder, "Contracts", mimeFolder, folderA),
		docInside:   file(docInside, "NDA draft", mimeDoc, subFolder),
		sheetInside: file(sheetInside, "Register", mimeSheet, folderA),
		textInside:  file(textInside, "notes.txt", "text/plain", folderA),
		pdfInside:   file(pdfInside, "scan.pdf", "application/pdf", folderA),
		linkOut:     file(linkOut, "Payroll shortcut", mimeShortcut, folderA),
		linkIn:      file(linkIn, "NDA shortcut", mimeShortcut, folderA),
		folderB:     file(folderB, "HR", mimeFolder, rootID),
		secretDoc:   file(secretDoc, "Payroll", mimeDoc, folderB),
		sharedDrive: file(sharedDrive, "Team drive", mimeFolder),
		driveFile:   file(driveFile, "Team plan", mimeDoc, sharedDrive),
		orphanDoc:   file(orphanDoc, "From a partner", mimeDoc),
	}
	t[linkOut]["shortcutDetails"] = map[string]any{"targetId": secretDoc, "targetMimeType": mimeDoc}
	t[linkIn]["shortcutDetails"] = map[string]any{"targetId": docInside, "targetMimeType": mimeDoc}
	return t
}

// contents is what the fake's files hold, for export, download and full-text search.
var contents = map[string]string{
	docInside:   "# NDA\n\nThe termination clause is in section 9.",
	sheetInside: "no,party\n1,Acme",
	textInside:  "plain notes about termination",
	pdfInside:   "%PDF-1.7 termination",
	secretDoc:   "Salaries and termination pay.",
	driveFile:   "Team plan for Q1.",
	orphanDoc:   "A partner's termination terms.",
}

var (
	inParentsRe = regexp.MustCompile(`'([^']+)' in parents`)
	fullTextRe  = regexp.MustCompile(`fullText contains '((?:[^'\\]|\\.)*)'`)
)

// driveTree serves files.get, files.list, export and download for the tree;
// "root" is an alias for rootID. status forces an HTTP status for a file ID.
func driveTree(f *fake, t map[string]map[string]any, status map[string]int) {
	f.drive = func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/drive")
		q := r.URL.Query()
		if p == "/files" {
			var out []map[string]any
			var ids []string
			for id := range t {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			parent, text := "", ""
			if m := inParentsRe.FindStringSubmatch(q.Get("q")); m != nil {
				parent = m[1]
			}
			if m := fullTextRe.FindStringSubmatch(q.Get("q")); m != nil {
				text = strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(m[1])
			}
			for _, id := range ids {
				m := t[id]
				ps, _ := m["parents"].([]string)
				if parent != "" && !slices.Contains(ps, parent) {
					continue
				}
				if text != "" && !strings.Contains(contents[id], text) {
					continue
				}
				out = append(out, m)
			}
			// Drive sorts for the caller only when asked to.
			if q.Get("orderBy") == "folder,name" {
				sort.SliceStable(out, func(i, j int) bool {
					fi, fj := out[i]["mimeType"] == mimeFolder, out[j]["mimeType"] == mimeFolder
					if fi != fj {
						return fi
					}
					return out[i]["name"].(string) < out[j]["name"].(string)
				})
			}
			page := map[string]any{"files": out}
			if f.endless {
				page["nextPageToken"] = "more"
			}
			json.NewEncoder(w).Encode(page)
			return
		}
		id, export := strings.CutSuffix(strings.TrimPrefix(p, "/files/"), "/export")
		if id == "root" {
			id = rootID
		}
		if code := status[id]; code != 0 {
			http.Error(w, `{"error":{"message":"no"}}`, code)
			return
		}
		m, ok := t[id]
		if !ok {
			http.Error(w, `{"error":{"message":"File not found"}}`, http.StatusNotFound)
			return
		}
		if export || q.Get("alt") == "media" {
			f.calls["content:"+id]++
			f.queries["content:"+id] = r.URL.RawQuery
			w.Write([]byte(contents[id]))
			return
		}
		json.NewEncoder(w).Encode(m)
	}
}

func scoped(ids ...string) context.Context { return tools.WithScope(context.Background(), ids) }

func TestFileID(t *testing.T) {
	const id = "1AbC_dEf-GhIjKlMnOpQrStUvWxYz012345"
	for _, in := range []string{
		id, " " + id + " ",
		"https://drive.google.com/file/d/" + id + "/view?usp=sharing",
		"https://docs.google.com/document/d/" + id + "/edit#heading=h.x",
		"https://docs.google.com/spreadsheets/d/" + id + "/edit?gid=0",
		"https://docs.google.com/presentation/d/" + id,
		"https://docs.google.com/document/u/1/d/" + id + "/edit",
		"https://drive.google.com/drive/folders/" + id + "?resourcekey=x",
		"https://drive.google.com/drive/u/0/folders/" + id,
		"https://drive.google.com/open?id=" + id,
	} {
		if got, err := fileID(in); err != nil || got != id {
			t.Errorf("fileID(%q) = %q, %v", in, got, err)
		}
	}
	if got, err := fileID("root"); err != nil || got != "root" {
		t.Errorf("root: %q %v", got, err)
	}
	for _, in := range []string{"", "short", "has space in it", "https://evil.example/file/d/" + id, "https://drive.google.com/", "../../etc/passwd"} {
		if got, err := fileID(in); err == nil {
			t.Errorf("fileID(%q) = %q, want an error", in, got)
		}
	}
}

func TestParseScope(t *testing.T) {
	g := New("c", "s", "https://v.example")
	if g.ScopeKey() != "google" {
		t.Errorf("ScopeKey = %s", g.ScopeKey())
	}
	for raw, want := range map[string]string{
		`"` + folderA + `"`:                                        folderA,
		`["` + folderA + `","` + docInside + `"]`:                  folderA + "," + docInside,
		`"https://drive.google.com/drive/folders/` + folderA + `"`: folderA,
		`"*"`: "*",
	} {
		got, err := g.ParseScope(json.RawMessage(raw))
		if err != nil || strings.Join(got.([]string), ",") != want {
			t.Errorf("ParseScope(%s) = %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{`["*","` + folderA + `"]`, `"root"`, `"x"`, `{}`, `[]`, `""`} {
		if got, err := g.ParseScope(json.RawMessage(raw)); err == nil {
			t.Errorf("ParseScope(%s) = %v, want an error", raw, got)
		}
	}
	if err := g.CheckScope(nil, "google_drive_read", nil); err != nil {
		t.Errorf("CheckScope: %v", err)
	}
}

func TestWithin(t *testing.T) {
	f, g := newFake(t)
	deep := tree()
	prev := folderB
	for i := range 21 {
		id := fmt.Sprintf("deep-level-%03d", i)
		deep[id] = map[string]any{"id": id, "name": id, "mimeType": mimeFolder, "parents": []string{prev}}
		prev = id
	}
	driveTree(f, deep, map[string]int{})
	inA := scoped(folderA)
	for name, tc := range map[string]struct {
		ctx  context.Context
		id   string
		want bool
	}{
		"file two levels down":            {inA, docInside, true},
		"direct child":                    {inA, sheetInside, true},
		"the allowed folder itself":       {inA, folderA, true},
		"sibling folder's file":           {inA, secretDoc, false},
		"shortcut target outside":         {inA, linkOut, false},
		"shortcut to a file inside":       {inA, linkIn, true},
		"the allowed folder's parent":     {inA, rootID, false},
		"shared drive named in the scope": {scoped(sharedDrive), driveFile, true},
		"shared drive not in the scope":   {inA, driveFile, false},
		"no parents":                      {inA, orphanDoc, false},
		"no parents, named itself":        {scoped(orphanDoc), orphanDoc, true},
		"a shortcut named in the scope":   {scoped(linkOut), linkOut, false},
		"whole drive":                     {scoped("*"), secretDoc, true},
		"no limiting token":               {context.Background(), secretDoc, true},
		"21 levels below the allowed one": {scoped(folderB), prev, false},
		"empty scope":                     {scoped(), docInside, false},
	} {
		got, err := g.within(tc.ctx, creds, tc.id, newWalk(0))
		if err != nil || got != tc.want {
			t.Errorf("%s: within = %v, %v; want %v", name, got, err, tc.want)
		}
	}
}

func TestWithinParentCannotBeOpened(t *testing.T) {
	f, g := newFake(t)
	for _, code := range []int{404, 403} {
		driveTree(f, tree(), map[string]int{subFolder: code})
		if ok, err := g.within(scoped(folderA), creds, docInside, newWalk(0)); ok || err != nil {
			t.Errorf("parent answering %d: %v, %v", code, ok, err)
		}
	}
	// The file itself missing is an error, not a silent "outside".
	driveTree(f, tree(), map[string]int{docInside: 404})
	if _, err := g.within(scoped(folderA), creds, docInside, newWalk(0)); !errors.Is(err, errNotFound) {
		t.Errorf("missing file: %v", err)
	}
}

func TestWithinRemembers(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	w := newWalk(0)
	for _, id := range []string{sheetInside, textInside, pdfInside} {
		if ok, err := g.within(scoped(sharedDrive), creds, id, w); ok || err != nil {
			t.Fatalf("%s: %v %v", id, ok, err)
		}
	}
	if n := f.calls["/files/"+folderA] + f.calls["/files/"+rootID]; n != 2 {
		t.Errorf("shared ancestors were looked up %d times, want 2", n)
	}
}

func TestWithinBudget(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	if _, err := g.within(scoped(sharedDrive), creds, docInside, newWalk(2)); !errors.Is(err, errOverBudget) {
		t.Errorf("budget of 2: %v", err)
	}
}

func TestRequire(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	if err := g.require(scoped(folderA), creds, "google_drive_read", docInside, newWalk(0)); err != nil {
		t.Errorf("inside: %v", err)
	}
	err := g.require(scoped(folderA), creds, "google_drive_read", secretDoc, newWalk(0))
	if !tools.IsRefusal(err) || !strings.Contains(err.Error(), "outside this token's scope") || strings.Contains(err.Error(), "Payroll") {
		t.Errorf("outside: %v", err)
	}
}

// Drive answers 403 for a rate limit too. That is not "outside the scope".
func TestRateLimitIsNotOutside(t *testing.T) {
	f, g := newFake(t)
	driveTree(f, tree(), map[string]int{})
	inner := f.drive
	f.drive = func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/files/"+subFolder) {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"error":{"code":403,"message":"User rate limit exceeded.","errors":[{"reason":"userRateLimitExceeded"}]}}`))
			return
		}
		inner(w, r)
	}
	ok, err := g.within(scoped(folderA), creds, docInside, newWalk(0))
	if ok || err == nil || errors.Is(err, errForbidden) || !strings.Contains(err.Error(), "try again") {
		t.Errorf("rate-limited parent: %v, %v", ok, err)
	}
	err = g.require(scoped(folderA), creds, "google_drive_read", docInside, newWalk(0))
	if err == nil || tools.IsRefusal(err) {
		t.Errorf("require under a rate limit: %v", err)
	}
}
