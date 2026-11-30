package obsidian

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

const (
	maxNote     = 256 << 10
	toolTimeout = 2 * time.Minute
)

func (o *Obsidian) Tools() []tools.Tool {
	find := " Without embeddings, find things by starting from an index note or obsidian_list, " +
		"following links with obsidian_links, then obsidian_search."
	return []tools.Tool{
		{
			Name:        "obsidian_search",
			Description: "Search notes in your Obsidian vault (read-only) for every word of the query, in the path or the text. Returns each note's path and matching lines." + find,
			Schema: tools.Object(map[string]any{
				"query": tools.Str("words that must all appear, case-insensitive"),
				"path":  tools.Str("only search this folder"),
				"limit": tools.Int("notes to return (default 20, max 100)"),
			}, "query"),
			Timeout: toolTimeout, Run: o.locked(o.search),
		},
		{
			Name:        "obsidian_list",
			Description: "List a folder of your Obsidian vault (read-only): subfolders, then notes with their description or first heading." + find,
			Schema:      tools.Object(map[string]any{"path": tools.Str("folder; empty for the top of the vault")}),
			Timeout:     toolTimeout, Run: o.locked(o.list),
		},
		{
			Name: "obsidian_read",
			Description: "Read one note of your Obsidian vault (read-only). Returns its hash (pass it to obsidian_replace), " +
				"its text, and the notes its links point to.",
			Schema:  tools.Object(map[string]any{"path": tools.Str("note path, such as work/index.md")}, "path"),
			Timeout: toolTimeout, Run: o.locked(o.read),
		},
		{
			Name:        "obsidian_links",
			Description: "Show the links of one note (read-only): the notes it links to and the notes that link to it.",
			Schema:      tools.Object(map[string]any{"path": tools.Str("note path")}, "path"),
			Timeout:     toolTimeout, Run: o.locked(o.links),
		},
		{
			Name:        "obsidian_create",
			Description: "Create a new note in your Obsidian vault and push it. Refused when the note exists.",
			Schema: tools.Object(map[string]any{
				"path":    tools.Str("note path ending in .md"),
				"content": tools.Str("markdown"),
			}, "path", "content"),
			Destructive: true, Timeout: toolTimeout, Run: o.locked(o.create),
		},
		{
			Name:        "obsidian_append",
			Description: "Add markdown to the end of an existing note in your Obsidian vault and push it. The rest of the note is left as it is.",
			Schema: tools.Object(map[string]any{
				"path":    tools.Str("note path"),
				"content": tools.Str("markdown to add"),
			}, "path", "content"),
			Destructive: true, Timeout: toolTimeout, Run: o.locked(o.append),
		},
		{
			Name: "obsidian_replace",
			Description: "Replace the whole text of a note in your Obsidian vault and push it, for knowledge that has gone stale. " +
				"Pass the hash obsidian_read gave; refused when the note changed since.",
			Schema: tools.Object(map[string]any{
				"path":          tools.Str("note path"),
				"content":       tools.Str("the note's new markdown"),
				"expected_hash": tools.Str("hash from obsidian_read, at least 12 characters"),
			}, "path", "content", "expected_hash"),
			Destructive: true, Timeout: toolTimeout, Run: o.locked(o.replace),
		},
	}
}

// call is what a tool's body gets: the person's clone, already locked.
type call struct {
	ctx     context.Context
	creds   tools.Creds
	repo    *repo
	p       *person
	scope   []string
	limited bool
}

func (c *call) visible(rel string) bool { return !c.limited || inScope(c.scope, rel) }

func (o *Obsidian) locked(fn func(*call, json.RawMessage) (string, error)) func(context.Context, tools.Creds, json.RawMessage) (string, error) {
	return func(ctx context.Context, cr tools.Creds, raw json.RawMessage) (string, error) {
		r, p, unlock, err := o.open(ctx, cr)
		if err != nil {
			return "", err
		}
		defer unlock()
		c := &call{ctx: ctx, creds: cr, repo: r, p: p}
		if s, ok := tools.ScopeOf(ctx); ok {
			c.scope, _ = s.([]string)
			c.limited = true
		}
		out, err := fn(c, raw)
		return out, hidePaths(err, r.dir)
	}
}

// hidePaths keeps where vaults live on the server out of what agents see:
// file system errors name the absolute path, which becomes vault-relative.
func hidePaths(err error, dir string) error {
	if err == nil || !strings.Contains(err.Error(), dir) {
		return err
	}
	msg := strings.ReplaceAll(strings.ReplaceAll(err.Error(), dir+string(filepath.Separator), ""), dir, "the vault")
	if tools.IsRefusal(err) {
		return tools.Refuse("%s", strings.TrimPrefix(msg, "refused: "))
	}
	return errors.New(msg)
}

// runeStart moves n back to the start of a UTF-8 character, so a cut never splits one.
func runeStart(s string, n int) int {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// fresh brings the clone up to date for a read.
func (o *Obsidian) fresh(c *call) error { return explain(c.repo.refresh(c.ctx, o.maxAge)) }

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// notes lists every note in the clone, skipping hidden entries and symbolic links.
func notes(root string) []string {
	var out []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if p != root && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out
}

// readNote checks the path and scope and reads the note.
func (c *call) readNote(rel string) ([]byte, error) {
	rel, err := cleanNote(rel)
	if err != nil {
		return nil, err
	}
	if !c.visible(rel) {
		return nil, tools.Refuse("%s is outside this token's scope", rel)
	}
	if err := noSymlink(c.repo.dir, rel); err != nil {
		return nil, tools.Refuse("%v", err)
	}
	b, err := os.ReadFile(filepath.Join(c.repo.dir, filepath.FromSlash(rel)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("there is no note at %s", rel)
	}
	return b, err
}

func (o *Obsidian) search(c *call, raw json.RawMessage) (string, error) {
	var a struct {
		Query, Path string
		Limit       int
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	words := strings.Fields(strings.ToLower(a.Query))
	if len(words) == 0 {
		return "", errors.New("query is empty")
	}
	folder, err := cleanFolder(a.Path)
	if err != nil {
		return "", err
	}
	a.Limit = min(max(a.Limit, 0), 100)
	if a.Limit == 0 {
		a.Limit = 20
	}
	if err := o.fresh(c); err != nil {
		return "", err
	}
	var b strings.Builder
	found := 0
	for _, n := range notes(c.repo.dir) {
		if folder != "" && !strings.HasPrefix(n, folder+"/") || !c.visible(n) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(c.repo.dir, filepath.FromSlash(n)))
		if err != nil {
			continue
		}
		hay := strings.ToLower(n + "\n" + string(data))
		if !all(hay, words) {
			continue
		}
		if found == a.Limit {
			fmt.Fprintf(&b, "[more notes match; narrow the query or raise limit]\n")
			break
		}
		found++
		fmt.Fprintf(&b, "%s\n", n)
		shown := 0
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		for line := 1; sc.Scan() && shown < 3; line++ {
			if anyWord(strings.ToLower(sc.Text()), words) {
				fmt.Fprintf(&b, "  %d: %s\n", line, cut(sc.Text(), 200))
				shown++
			}
		}
	}
	if found == 0 {
		return "no notes match", nil
	}
	return b.String(), nil
}

func all(s string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}

func anyWord(s string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:runeStart(s, n)] + "…"
	}
	return s
}

func (o *Obsidian) list(c *call, raw json.RawMessage) (string, error) {
	var a struct{ Path string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	folder, err := cleanFolder(a.Path)
	if err != nil {
		return "", err
	}
	if err := o.fresh(c); err != nil {
		return "", err
	}
	if folder != "" {
		if c.limited && !inScope(c.scope, folder+"/") && !leadsInto(c.scope, folder) {
			return "", tools.Refuse("%s is outside this token's scope", folder)
		}
		if err := noSymlink(c.repo.dir, folder); err != nil {
			return "", tools.Refuse("%v", err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(c.repo.dir, filepath.FromSlash(folder)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("there is no folder %s", folder)
	}
	if err != nil {
		return "", err
	}
	join := func(name string) string {
		if folder == "" {
			return name
		}
		return folder + "/" + name
	}
	var dirs, files []string
	for _, e := range entries {
		rel := join(e.Name())
		switch {
		case strings.HasPrefix(e.Name(), ".") || e.Type()&fs.ModeSymlink != 0:
		case e.IsDir():
			if !c.limited || inScope(c.scope, rel+"/") || leadsInto(c.scope, rel) {
				dirs = append(dirs, rel+"/")
			}
		case !c.visible(rel):
		case strings.HasSuffix(e.Name(), ".md"):
			line := rel
			if data, err := os.ReadFile(filepath.Join(c.repo.dir, filepath.FromSlash(rel))); err == nil {
				if d := describe(string(data)); d != "" {
					line += " — " + d
				}
			}
			files = append(files, line)
		default:
			if fi, err := e.Info(); err == nil {
				files = append(files, fmt.Sprintf("%s (%d bytes)", rel, fi.Size()))
			}
		}
	}
	if len(dirs)+len(files) == 0 {
		return "the folder is empty", nil
	}
	return strings.Join(append(dirs, files...), "\n"), nil
}

// describe is a note's frontmatter description, else its first heading.
func describe(md string) string {
	if rest, ok := strings.CutPrefix(md, "---\n"); ok {
		if fm, _, ok := strings.Cut(rest, "\n---"); ok {
			for _, l := range strings.Split(fm, "\n") {
				if v, ok := strings.CutPrefix(l, "description:"); ok {
					return cut(strings.Trim(strings.TrimSpace(v), `"'`), 200)
				}
			}
		}
	}
	for _, l := range strings.Split(md, "\n") {
		if h, ok := strings.CutPrefix(l, "# "); ok {
			return cut(strings.TrimSpace(h), 200)
		}
	}
	return ""
}

// outgoing lists where the note's links lead, hiding paths outside the scope.
func (c *call) outgoing(from string, md string, all []string) []string {
	var out []string
	for _, t := range parseLinks(md) {
		res := resolveLink(all, from, t)
		var seen []string
		for _, r := range res {
			if c.visible(r) {
				seen = append(seen, r)
			}
		}
		switch {
		case len(seen) > 0:
			out = append(out, t+" -> "+strings.Join(seen, ", "))
		case c.limited:
			out = append(out, t+" -> (outside this token's scope, or missing)")
		default:
			out = append(out, t+" -> (no such note)")
		}
	}
	return out
}

func (o *Obsidian) read(c *call, raw json.RawMessage) (string, error) {
	var a struct{ Path string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if err := o.fresh(c); err != nil {
		return "", err
	}
	data, err := c.readNote(a.Path)
	if err != nil {
		return "", err
	}
	body := string(data)
	if limit := tools.MaxOutput - 8<<10; len(body) > limit {
		body = body[:runeStart(body, limit)] + fmt.Sprintf("\n[cut: note is %d bytes]", len(data))
	}
	out := "hash: " + hashOf(data)[:16] + "\n\n" + body
	if links := c.outgoing(a.Path, string(data), notes(c.repo.dir)); len(links) > 0 {
		out += "\n\nlinks:\n" + strings.Join(links, "\n")
	}
	return out, nil
}

func (o *Obsidian) links(c *call, raw json.RawMessage) (string, error) {
	var a struct{ Path string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	if err := o.fresh(c); err != nil {
		return "", err
	}
	data, err := c.readNote(a.Path)
	if err != nil {
		return "", err
	}
	all := notes(c.repo.dir)
	var back []string
	for _, n := range all {
		if n == a.Path || !c.visible(n) {
			continue
		}
		md, err := os.ReadFile(filepath.Join(c.repo.dir, filepath.FromSlash(n)))
		if err != nil {
			continue
		}
		for _, t := range parseLinks(string(md)) {
			if slices.Contains(resolveLink(all, n, t), a.Path) {
				back = append(back, n)
				break
			}
		}
	}
	none := func(l []string) string {
		if len(l) == 0 {
			return "(none)"
		}
		return strings.Join(l, "\n")
	}
	return "outgoing:\n" + none(c.outgoing(a.Path, string(data), all)) + "\n\nbacklinks:\n" + none(back), nil
}

// writeNote runs one write tool: checks the path and size, then lets repo.write
// apply the change against the note as it is on the remote.
func (o *Obsidian) writeNote(c *call, tool, rel, content string, apply func(cur []byte, exists bool) ([]byte, error)) ([]byte, string, error) {
	rel, err := cleanNote(rel)
	if err != nil {
		return nil, "", err
	}
	if !c.visible(rel) {
		return nil, "", tools.Refuse("%s: %s is outside this token's scope", tool, rel)
	}
	if len(content) > maxNote {
		return nil, "", fmt.Errorf("%s: content is %d bytes; a note may be at most %d", tool, len(content), maxNote)
	}
	guarded := func(cur []byte, exists bool) ([]byte, error) {
		if err := noSymlink(c.repo.dir, rel); err != nil {
			return nil, tools.Refuse("%s: %v", tool, err)
		}
		out, err := apply(cur, exists)
		if err == nil && len(out) > maxNote {
			return nil, fmt.Errorf("%s: the note would be %d bytes; a note may be at most %d", tool, len(out), maxNote)
		}
		return out, err
	}
	out, err := c.repo.write(c.ctx, rel, author{Email: c.creds["email"], Caller: tools.CallerOf(c.ctx)}, tool, guarded)
	switch {
	case err == nil:
		ok := true
		c.p.writable = &ok
	case errors.Is(err, errReadOnly):
		no := false
		c.p.writable = &no
	}
	return out, rel, explain(err)
}

func (o *Obsidian) create(c *call, raw json.RawMessage) (string, error) {
	var a struct{ Path, Content string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	out, rel, err := o.writeNote(c, "obsidian_create", a.Path, a.Content, func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, tools.Refuse("obsidian_create: %s already exists; use obsidian_append or obsidian_replace", a.Path)
		}
		return []byte(a.Content), nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("created %s hash: %s", rel, hashOf(out)[:16]), nil
}

func (o *Obsidian) append(c *call, raw json.RawMessage) (string, error) {
	var a struct{ Path, Content string }
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	out, rel, err := o.writeNote(c, "obsidian_append", a.Path, a.Content, func(cur []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, tools.Refuse("obsidian_append: there is no note at %s; use obsidian_create", a.Path)
		}
		if len(cur) > 0 && cur[len(cur)-1] != '\n' {
			cur = append(cur, '\n')
		}
		return append(cur, a.Content...), nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("appended to %s hash: %s", rel, hashOf(out)[:16]), nil
}

func (o *Obsidian) replace(c *call, raw json.RawMessage) (string, error) {
	var a struct {
		Path, Content string
		Expected      string `json:"expected_hash"`
	}
	if err := tools.Args(raw, &a); err != nil {
		return "", err
	}
	want := strings.ToLower(strings.TrimSpace(a.Expected))
	if _, err := hex.DecodeString(want + strings.Repeat("0", len(want)%2)); len(want) < 12 || err != nil {
		return "", errors.New("obsidian_replace: expected_hash must be at least 12 hex characters, from obsidian_read")
	}
	out, rel, err := o.writeNote(c, "obsidian_replace", a.Path, a.Content, func(cur []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, tools.Refuse("obsidian_replace: there is no note at %s", a.Path)
		}
		if now := hashOf(cur); !strings.HasPrefix(now, want) {
			return nil, tools.Refuse("obsidian_replace: %s changed since it was read (its hash is now %s); read the note again", a.Path, now[:16])
		}
		return []byte(a.Content), nil
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("replaced %s hash: %s", rel, hashOf(out)[:16]), nil
}
