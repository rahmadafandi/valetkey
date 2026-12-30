package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
	"github.com/rahmadafandi/valetkey/internal/upstream"
)

const (
	mimeFolder   = "application/vnd.google-apps.folder"
	mimeDoc      = "application/vnd.google-apps.document"
	mimeSheet    = "application/vnd.google-apps.spreadsheet"
	mimeSlides   = "application/vnd.google-apps.presentation"
	mimeShortcut = "application/vnd.google-apps.shortcut"

	maxContent  = 10 << 20 // Drive's own export limit, and the most valetkey downloads
	searchPages = 5        // pages of 100 a scoped search reads before it stops
	listMax     = 1000     // children one list call shows
)

// exports is how each Google file type is read as text.
var exports = map[string]string{mimeDoc: "text/markdown", mimeSlides: "text/plain", mimeSheet: "text/csv"}

var typeNames = map[string]string{
	mimeFolder: "folder", mimeDoc: "Google Doc", mimeSheet: "Google Sheet", mimeSlides: "Google Slides", mimeShortcut: "shortcut",
}

// textBlob reports whether a stored file's type is text valetkey can hand over as is.
func textBlob(mime string) bool {
	return strings.HasPrefix(mime, "text/") ||
		slices.Contains([]string{"application/json", "application/xml", "application/yaml", "application/x-yaml"}, mime)
}

func (g *Google) Tools() []tools.Tool {
	read := []tools.Tool{
		{
			Name: "google_drive_search",
			Description: "Search Google Drive by the words in files (read-only). Each result gives the file's name, type, " +
				"modified time, ID and link; read one with google_drive_read. With folder, only that folder's direct children are searched.",
			Schema: tools.Object(map[string]any{
				"query":  tools.Str("words to look for in the files' text and names"),
				"folder": tools.Str("folder ID or link; searches only the files directly in it"),
				"limit":  tools.Int("most results to return, 1 to 50; default 20"),
			}, "query"),
			Timeout: 90 * time.Second,
			Run:     g.search,
		},
		{
			Name:        "google_drive_list",
			Description: "List what is directly in a Google Drive folder (read-only), folders first. A shortcut shows the ID of the file it points to.",
			Schema: tools.Object(map[string]any{
				"folder": tools.Str(`folder ID or link, or "root" for the top of My Drive`),
			}, "folder"),
			Run: g.list,
		},
		{
			Name: "google_drive_read",
			Description: "Read one Google Drive file as text (read-only): a Google Doc as markdown, a Sheet as CSV, Slides as plain text, " +
				"and text files as they are. Other types, such as PDF and Office files, cannot be read yet.",
			Schema: tools.Object(map[string]any{
				"file": tools.Str("file ID or link"),
			}, "file"),
			Timeout: 60 * time.Second,
			Run:     g.read,
		},
		{
			Name: "google_sheets_read",
			Description: "Read a Google Sheet by tab or range (read-only). Without range it lists the tabs and their sizes; " +
				"with one it returns those cells as CSV, as the sheet displays them.",
			Schema: tools.Object(map[string]any{
				"file":  tools.Str("Google Sheet ID or link"),
				"range": tools.Str(`a tab name or A1 range, such as "Costs" or "Costs!A1:D20"`),
			}, "file"),
			Run: g.sheetsRead,
		},
		{
			Name: "google_slides_read",
			Description: "Read a Google Slides presentation slide by slide (read-only): each slide's number and the text on it. " +
				"The numbers are what google_slides_arrange takes.",
			Schema: tools.Object(map[string]any{"file": tools.Str("Google Slides ID or link")}, "file"),
			Run:    g.slidesRead,
		},
		{
			Name: "google_structure_read",
			Description: "Read the raw structure of a Google Doc, Sheet or Slides presentation as the API's JSON (read-only): positions, tab IDs, " +
				"object IDs and styles, which google_batch_update needs. It is large; give fields, a field mask as the API documents it, to get only " +
				"the part you need. To read what a file says, use the other read tools.",
			Schema: tools.Object(map[string]any{
				"file":   tools.Str("Google Doc, Sheet or Slides ID or link"),
				"fields": tools.Str(`a field mask, such as "tabs(tabProperties,documentTab(body(content(startIndex,endIndex,paragraph))))" for a Doc or "sheets.properties" for a Sheet`),
			}, "file"),
			Timeout: 60 * time.Second,
			Run:     g.structureRead,
		},
	}
	return append(append(read, g.writeTools()...), g.calendarTools()...)
}

// line is one file as the tools show it.
func line(m meta) string {
	kind := typeNames[m.MimeType]
	if kind == "" {
		kind = m.MimeType
	}
	s := fmt.Sprintf("%s — %s — modified %s — id %s — %s", m.Name, kind, m.ModifiedTime, m.ID, m.WebViewLink)
	if m.Shortcut != nil && m.Shortcut.TargetID != "" {
		s += " → shortcut to " + m.Shortcut.TargetID
	}
	return s
}

func (g *Google) read(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	var a struct {
		File string `json:"file"`
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	id, err := fileID(a.File)
	if err != nil {
		return "", fmt.Errorf("google_drive_read: %w", err)
	}
	w := newWalk(0)
	if err := g.require(ctx, c, "google_drive_read", id, w); err != nil {
		return "", err
	}
	m, err := g.target(ctx, c, id, w)
	if err != nil {
		return "", err
	}
	head := line(m)
	if via, _ := g.lookup(ctx, c, id, w); via.ID != m.ID {
		head += fmt.Sprintf("\n(opened through the shortcut %s (id %s))", via.Name, via.ID)
	}
	var body []byte
	switch {
	case m.MimeType == mimeFolder:
		return "", fmt.Errorf("google_drive_read: %s is a folder; use google_drive_list", m.Name)
	case exports[m.MimeType] != "":
		body, err = g.getRaw(ctx, c, "/files/"+url.PathEscape(m.ID)+"/export", url.Values{"mimeType": {exports[m.MimeType]}}, maxContent)
	case textBlob(m.MimeType):
		body, err = g.getRaw(ctx, c, "/files/"+url.PathEscape(m.ID), url.Values{"alt": {"media"}}, maxContent)
	default:
		return "", fmt.Errorf("google_drive_read: valetkey cannot read files of type %s yet\n%s", m.MimeType, head)
	}
	if err != nil {
		return "", err
	}
	return head + "\n\n" + string(body), nil
}

type fileList struct {
	Files         []meta `json:"files"`
	NextPageToken string `json:"nextPageToken"`
}

// files runs one files.list page, across My Drive and shared drives.
func (g *Google) files(ctx context.Context, c tools.Creds, q url.Values) (fileList, error) {
	q.Set("includeItemsFromAllDrives", "true")
	q.Set("fields", "nextPageToken,files("+metaFields+")")
	var out fileList
	return out, g.get(ctx, c, "/files", q, &out)
}

func (g *Google) list(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	var a struct {
		Folder string `json:"folder"`
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	id, err := fileID(a.Folder)
	if err != nil {
		return "", fmt.Errorf("google_drive_list: %w", err)
	}
	if s, limited := tools.ScopeOf(ctx); limited && id == "root" {
		if allowed, _ := s.([]string); !slices.Contains(allowed, wholeDrive) {
			return "", tools.Refuse("google_drive_list: this token cannot list the top of My Drive; list a folder in its scope: %s", strings.Join(allowed, ", "))
		}
	}
	w := newWalk(0)
	if err := g.require(ctx, c, "google_drive_list", id, w); err != nil {
		return "", err
	}
	folder, err := g.target(ctx, c, id, w)
	if err != nil {
		return "", err
	}
	if folder.MimeType != mimeFolder {
		return "", fmt.Errorf("google_drive_list: %s is not a folder; read it with google_drive_read", folder.Name)
	}
	var lines []string
	q := url.Values{"q": {"'" + folder.ID + "' in parents and trashed = false"}, "orderBy": {"folder,name"}, "pageSize": {"200"}}
	for {
		page, err := g.files(ctx, c, q)
		if err != nil {
			return "", err
		}
		for _, m := range page.Files {
			lines = append(lines, line(m))
		}
		if page.NextPageToken == "" || len(lines) >= listMax {
			if page.NextPageToken != "" {
				lines = append(lines, fmt.Sprintf("list stopped at %d items; the folder holds more", len(lines)))
			}
			break
		}
		q.Set("pageToken", page.NextPageToken)
	}
	if len(lines) == 0 {
		return "The folder is empty.", nil
	}
	return strings.Join(lines, "\n"), nil
}

func (g *Google) search(ctx context.Context, c tools.Creds, raw json.RawMessage) (string, error) {
	var a struct {
		Query  string `json:"query"`
		Folder string `json:"folder"`
		Limit  int    `json:"limit"`
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if a.Query = strings.TrimSpace(a.Query); a.Query == "" {
		return "", errors.New("google_drive_search: query is required")
	}
	switch {
	case a.Limit == 0:
		a.Limit = 20
	case a.Limit < 1 || a.Limit > 50:
		return "", errors.New("google_drive_search: limit must be from 1 to 50")
	}
	w := newWalk(g.searchBudget)
	query := "fullText contains '" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(a.Query) + "' and trashed = false"
	inFolder := a.Folder != ""
	if inFolder {
		id, err := fileID(a.Folder)
		if err != nil {
			return "", fmt.Errorf("google_drive_search: %w", err)
		}
		// The folder check is the caller's own question, so it is not on the search's budget.
		fw := newWalk(0)
		if err := g.require(ctx, c, "google_drive_search", id, fw); err != nil {
			return "", err
		}
		folder, err := g.target(ctx, c, id, fw)
		if err != nil {
			return "", err
		}
		query += " and '" + folder.ID + "' in parents"
	}
	q := url.Values{"q": {query}, "pageSize": {"100"}, "corpora": {"allDrives"}}
	var lines []string
	early := false
pages:
	for page := 0; page < searchPages; page++ {
		res, err := g.files(ctx, c, q)
		if err != nil {
			return "", err
		}
		for _, m := range res.Files {
			// A direct child of a checked folder is inside, unless it is a
			// shortcut: that counts as the file it points at.
			if !inFolder || m.Shortcut != nil {
				w.metas[m.ID] = m
				ok, err := g.within(ctx, c, m.ID, w)
				if errors.Is(err, errOverBudget) {
					early = true
					break pages
				}
				// A result that cannot be checked is left out, like one outside the scope.
				if err != nil && !errors.Is(err, errNotFound) && !errors.Is(err, errForbidden) {
					if errors.Is(err, upstream.ErrUnauthorized) || ctx.Err() != nil {
						return "", err
					}
					// The error names the file it was about, which may be one this token must not learn of.
					if errors.Is(err, errBusy) {
						return "", fmt.Errorf("google_drive_search: %w", errBusy)
					}
					return "", errors.New("google_drive_search: Google Drive failed while the results were checked against this token's scope; try again")
				}
				if err != nil || !ok {
					continue
				}
			}
			if lines = append(lines, line(m)); len(lines) == a.Limit {
				break pages
			}
		}
		if res.NextPageToken == "" {
			break
		}
		if page == searchPages-1 {
			early = true
		}
		q.Set("pageToken", res.NextPageToken)
	}
	if early {
		// Says nothing of what was skipped: only that the search is incomplete.
		lines = append(lines, "search stopped early: too many files to check against this token's scope; search within a folder or use more specific words")
	}
	if len(lines) == 0 {
		return "No files match.", nil
	}
	return strings.Join(lines, "\n"), nil
}
