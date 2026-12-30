package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

// wholeDrive is the scope entry that reaches every file the account can open.
const wholeDrive = "*"

// maxLevels bounds how far up the tree within walks looking for an allowed folder.
const maxLevels = 20

var errOverBudget = errors.New("too many lookups to check")

var (
	idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{10,}$`)
	// The places a Drive link carries its file's ID.
	linkRe = regexp.MustCompile(`/(?:file|document|spreadsheets|presentation|forms)/(?:u/\d+/)?d/([A-Za-z0-9_-]{10,})|/folders/([A-Za-z0-9_-]{10,})`)
)

// fileID reads a file or folder as its ID, as a Drive or Docs link, or as the
// alias root for My Drive.
func fileID(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "root" || idRe.MatchString(s) {
		return s, nil
	}
	if u, err := url.Parse(s); err == nil && u.Scheme == "https" && (u.Host == "google.com" || strings.HasSuffix(u.Host, ".google.com")) {
		if m := linkRe.FindStringSubmatch(u.Path); m != nil {
			return m[1] + m[2], nil
		}
		if id := u.Query().Get("id"); idRe.MatchString(id) {
			return id, nil
		}
	}
	return "", fmt.Errorf("expected a Drive file or folder ID or link, got %q", s)
}

func (g *Google) ScopeKey() string { return "google" }

// ParseScope reads folder and file IDs or links; a token reaches those and
// everything under them. An entry "calendar:<ID>" is one calendar. The single
// entry * is the whole Drive and every calendar.
func (g *Google) ParseScope(raw json.RawMessage) (any, error) {
	list, err := tools.StringOrList(raw)
	if err != nil || len(list) == 0 {
		return nil, errors.New(`expected a Drive folder or file ID or link, a list of them, or "*" for the whole Drive`)
	}
	if slices.Contains(list, wholeDrive) {
		if len(list) > 1 {
			return nil, errors.New(`"*" is the whole Drive, so it cannot be listed with other entries`)
		}
		return list, nil
	}
	ids := make([]string, 0, len(list))
	for _, s := range list {
		if strings.HasPrefix(s, calendarPrefix) {
			if s == calendarPrefix {
				return nil, errors.New(`name the calendar after "calendar:", such as "calendar:primary"`)
			}
			ids = append(ids, s)
			continue
		}
		id, err := fileID(s)
		if err != nil {
			return nil, err
		}
		if id == "root" {
			return nil, errors.New(`name folders, or "*" for the whole Drive; "root" is not a scope entry`)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// CheckScope lets every call through: whether a file sits under an allowed
// folder can only be answered by Drive, so each tool's Run asks, through within.
func (g *Google) CheckScope(any, string, json.RawMessage) error { return nil }

// meta is what valetkey reads about one file.
type meta struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	MimeType     string   `json:"mimeType"`
	ModifiedTime string   `json:"modifiedTime"`
	WebViewLink  string   `json:"webViewLink"`
	Parents      []string `json:"parents"`
	Shortcut     *struct {
		TargetID       string `json:"targetId"`
		TargetMimeType string `json:"targetMimeType"`
	} `json:"shortcutDetails"`
}

const metaFields = "id,name,mimeType,modifiedTime,webViewLink,parents,shortcutDetails"

// walk carries what one tool call has learned about the tree.
type walk struct {
	metas  map[string]meta
	seen   map[string]bool // within's answers so far, by ID
	capped bool            // left counts down
	left   int             // lookups left when capped
}

// newWalk starts a walk allowed budget lookups; 0 means no limit.
func newWalk(budget int) *walk {
	return &walk{metas: map[string]meta{}, seen: map[string]bool{}, capped: budget > 0, left: budget}
}

// lookup reads a file's metadata, once per walk.
func (g *Google) lookup(ctx context.Context, c tools.Creds, id string, w *walk) (meta, error) {
	if m, ok := w.metas[id]; ok {
		return m, nil
	}
	if w.capped {
		if w.left == 0 {
			return meta{}, errOverBudget
		}
		w.left--
	}
	var m meta
	if err := g.get(ctx, c, "/files/"+url.PathEscape(id), url.Values{"fields": {metaFields}}, &m); err != nil {
		return meta{}, err
	}
	w.metas[id], w.metas[m.ID] = m, m
	return m, nil
}

// target follows a shortcut to the file it points at; other files are their own target.
func (g *Google) target(ctx context.Context, c tools.Creds, id string, w *walk) (meta, error) {
	m, err := g.lookup(ctx, c, id, w)
	if err != nil || m.Shortcut == nil || m.Shortcut.TargetID == "" {
		return m, err
	}
	return g.lookup(ctx, c, m.Shortcut.TargetID, w)
}

// within reports whether the file id is an allowed entry or sits under one. It
// returns true when no token limits the call. A shortcut counts as the file it
// points at, wherever the shortcut itself sits. A file with no parent to show,
// or under a parent the account cannot open, is outside. It returns
// errOverBudget when the walk's lookups ran out before it could tell.
// ponytail: one API call per level; cache across calls if deep trees get slow.
func (g *Google) within(ctx context.Context, c tools.Creds, id string, w *walk) (bool, error) {
	s, limited := tools.ScopeOf(ctx)
	if !limited {
		return true, nil
	}
	allowed, _ := s.([]string)
	if slices.Contains(allowed, wholeDrive) {
		return true, nil
	}
	m, err := g.target(ctx, c, id, w)
	if err != nil {
		return false, err
	}
	var path []string
	for level := 0; ; level++ {
		if ok, known := w.seen[m.ID]; known {
			return mark(w.seen, path, ok), nil
		}
		path = append(path, m.ID)
		if slices.Contains(allowed, m.ID) {
			return mark(w.seen, path, true), nil
		}
		if len(m.Parents) == 0 {
			return mark(w.seen, path, false), nil
		}
		if level == maxLevels {
			// Too deep to tell: outside, but nothing learned about the folders passed.
			return false, nil
		}
		parent := m.Parents[0]
		if ok, known := w.seen[parent]; known {
			return mark(w.seen, path, ok), nil
		}
		if slices.Contains(allowed, parent) {
			return mark(w.seen, append(path, parent), true), nil
		}
		m, err = g.lookup(ctx, c, parent, w)
		switch {
		case errors.Is(err, errNotFound) || errors.Is(err, errForbidden):
			// A parent the account cannot open is not a way into the scope.
			return mark(w.seen, append(path, parent), false), nil
		case err != nil:
			return false, err
		}
	}
}

func mark(seen map[string]bool, path []string, ok bool) bool {
	for _, id := range path {
		seen[id] = ok
	}
	return ok
}

// require refuses the call unless the file is within the token's scope.
func (g *Google) require(ctx context.Context, c tools.Creds, tool, id string, w *walk) error {
	ok, err := g.within(ctx, c, id, w)
	switch {
	case err != nil:
		return err
	case !ok:
		return tools.Refuse("%s: file %s is outside this token's scope; it reaches only the folders and files its scope lists, and what is under them", tool, id)
	}
	return nil
}
