package obsidian

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

var vaultFiles = map[string]string{
	"index.md":          "---\ndescription: where to start\n---\n# Index\nSee [[a]].\n",
	"work/a.md":         "# A\nLinks [[b]] and [[private/secret]].\nThe deploy runbook lives here.\n",
	"work/b.md":         "# B\nNothing to see.\n",
	"private/secret.md": "# Secret\nThe secret phrase. Back to [[a]].\n",
}

// testVault serves vaultFiles plus a symlink work/evil.md -> /etc/passwd and
// returns an Obsidian whose tools reach it, with creds for user u1.
func testVault(t *testing.T) (*Obsidian, tools.Creds, func(path, content string)) {
	t.Helper()
	url, push := newRemote(t, vaultFiles)
	// Relative, so it escapes the clone: go-git keeps absolute targets inside it.
	addSymlink(t, url, "work/evil.md", strings.Repeat("../", 40)+"etc/passwd")
	o := New(t.TempDir(), 10<<20, nil)
	o.endpoint = func(context.Context, tools.Creds) (string, transport.AuthMethod, error) { return url, nil, nil }
	o.maxAge = 0
	return o, tools.Creds{"user": "u1", "email": "rahmad@example.com", "branch": "master", "test_url": url}, push
}

func addSymlink(t *testing.T, url, path, target string) {
	t.Helper()
	dir := t.TempDir()
	r, err := git.PlainClone(dir, false, &git.CloneOptions{URL: url})
	if err != nil {
		t.Fatal(err)
	}
	full := filepath.Join(dir, path)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	wt.Add(path)
	sig := &object.Signature{Name: "x", Email: "x@example.com", When: time.Now()}
	if _, err := wt.Commit("symlink", &git.CommitOptions{Author: sig}); err != nil {
		t.Fatal(err)
	}
	if err := r.Push(&git.PushOptions{RefSpecs: []config.RefSpec{"refs/heads/master:refs/heads/master"}}); err != nil {
		t.Fatal(err)
	}
}

func runTool(t *testing.T, o *Obsidian, ctx context.Context, c tools.Creds, name, args string) (string, error) {
	t.Helper()
	for _, tl := range o.Tools() {
		if tl.Name == name {
			return tl.Run(ctx, c, json.RawMessage(args))
		}
	}
	t.Fatalf("no tool %s", name)
	return "", nil
}

func mustRun(t *testing.T, o *Obsidian, ctx context.Context, c tools.Creds, name, args string) string {
	t.Helper()
	out, err := runTool(t, o, ctx, c, name, args)
	if err != nil {
		t.Fatalf("%s %s: %v", name, args, err)
	}
	return out
}

func TestToolsAreDeclared(t *testing.T) {
	o := New(t.TempDir(), 1, nil)
	want := map[string]bool{"obsidian_search": false, "obsidian_list": false, "obsidian_read": false, "obsidian_links": false,
		"obsidian_create": true, "obsidian_append": true, "obsidian_replace": true}
	got := o.Tools()
	if len(got) != len(want) {
		t.Fatalf("%d tools, want %d", len(got), len(want))
	}
	for _, tl := range got {
		d, ok := want[tl.Name]
		if !ok || tl.Destructive != d || tl.Timeout != 2*time.Minute {
			t.Errorf("%s: destructive=%v timeout=%v", tl.Name, tl.Destructive, tl.Timeout)
		}
	}
}

func TestUnscopedSeesAll(t *testing.T) {
	o, c, _ := testVault(t)
	ctx := context.Background()
	if out := mustRun(t, o, ctx, c, "obsidian_search", `{"query":"secret phrase"}`); !strings.Contains(out, "private/secret.md") {
		t.Fatalf("search: %s", out)
	}
	out := mustRun(t, o, ctx, c, "obsidian_list", `{}`)
	for _, w := range []string{"private/", "work/", "index.md", "where to start"} {
		if !strings.Contains(out, w) {
			t.Errorf("list root lacks %q:\n%s", w, out)
		}
	}
	out = mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/a.md"}`)
	if !strings.HasPrefix(out, "hash: ") || !strings.Contains(out, "private/secret -> private/secret.md") || !strings.Contains(out, "b -> work/b.md") {
		t.Fatalf("read:\n%s", out)
	}
	out = mustRun(t, o, ctx, c, "obsidian_links", `{"path":"work/a.md"}`)
	if !strings.Contains(out, "backlinks:") || !strings.Contains(out, "index.md") || !strings.Contains(out, "private/secret.md") {
		t.Fatalf("links:\n%s", out)
	}
}

func TestScopedReadsHideOutside(t *testing.T) {
	o, c, _ := testVault(t)
	ctx := tools.WithScope(context.Background(), []string{"work/"})
	// work/a.md is in scope and its own text names [[private/secret]]; that text may show.
	// The out-of-scope note itself must never be a result.
	if out := mustRun(t, o, ctx, c, "obsidian_search", `{"query":"secret"}`); strings.Contains(out, "private/secret.md") || strings.Contains(out, "secret phrase") {
		t.Fatalf("search leaked:\n%s", out)
	}
	if out := mustRun(t, o, ctx, c, "obsidian_search", `{"query":"phrase"}`); out != "no notes match" {
		t.Fatalf("search leaked:\n%s", out)
	}
	out := mustRun(t, o, ctx, c, "obsidian_list", `{}`)
	if strings.Contains(out, "private") || strings.Contains(out, "index.md") || !strings.Contains(out, "work/") {
		t.Fatalf("list root:\n%s", out)
	}
	out = mustRun(t, o, ctx, c, "obsidian_links", `{"path":"work/a.md"}`)
	if strings.Contains(out, "private/secret.md") || strings.Contains(out, "index.md") || !strings.HasSuffix(out, "backlinks:\n(none)") {
		t.Fatalf("links leaked:\n%s", out)
	}
	out = mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/a.md"}`)
	if !strings.Contains(out, "private/secret -> (outside this token's scope") || strings.Contains(out, "private/secret.md") {
		t.Fatalf("read link:\n%s", out)
	}
	if _, err := runTool(t, o, ctx, c, "obsidian_read", `{"path":"private/secret.md"}`); !tools.IsRefusal(err) {
		t.Fatalf("read outside scope: %v", err)
	}
}

func TestSymlinkRefused(t *testing.T) {
	o, c, _ := testVault(t)
	ctx := context.Background()
	if _, err := runTool(t, o, ctx, c, "obsidian_read", `{"path":"work/evil.md"}`); err == nil {
		t.Fatal("read followed a symlink")
	}
	if out := mustRun(t, o, ctx, c, "obsidian_list", `{"path":"work"}`); strings.Contains(out, "evil") {
		t.Fatalf("list shows the symlink:\n%s", out)
	}
	if out := mustRun(t, o, ctx, c, "obsidian_search", `{"query":"root"}`); strings.Contains(out, "evil") {
		t.Fatalf("search followed the symlink:\n%s", out)
	}
	if _, err := runTool(t, o, ctx, c, "obsidian_append", `{"path":"work/evil.md","content":"x"}`); err == nil {
		t.Fatal("append wrote through a symlink")
	}
}

func hashLine(t *testing.T, out string) string {
	t.Helper()
	first, _, _ := strings.Cut(out, "\n")
	h, ok := strings.CutPrefix(first, "hash: ")
	if !ok || len(h) != 16 {
		t.Fatalf("no hash line in %q", first)
	}
	return h
}

func TestReplaceNeedsCurrentHash(t *testing.T) {
	o, c, push := testVault(t)
	ctx := context.Background()
	h := hashLine(t, mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/b.md"}`))
	push("work/b.md", "# B\nThe owner changed this.\n")
	_, err := runTool(t, o, ctx, c, "obsidian_replace", `{"path":"work/b.md","content":"agent\n","expected_hash":"`+h+`"}`)
	if !tools.IsRefusal(err) || !strings.Contains(err.Error(), "read the note again") {
		t.Fatalf("stale replace: %v", err)
	}
	h2 := hashLine(t, mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/b.md"}`))
	out := mustRun(t, o, ctx, c, "obsidian_replace", `{"path":"work/b.md","content":"agent\n","expected_hash":"`+h2[:12]+`"}`)
	if !strings.Contains(out, "replaced work/b.md") {
		t.Fatal(out)
	}
	if got := mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/b.md"}`); !strings.Contains(got, "\n\nagent\n") {
		t.Fatalf("after replace:\n%s", got)
	}
	if _, err := runTool(t, o, ctx, c, "obsidian_replace", `{"path":"work/b.md","content":"x","expected_hash":"abc"}`); err == nil {
		t.Fatal("a short expected_hash was accepted")
	}
}

func TestCreateAppendRules(t *testing.T) {
	o, c, _ := testVault(t)
	ctx := context.Background()
	for _, args := range []struct{ tool, args string }{
		{"obsidian_create", `{"path":"work/a.md","content":"x"}`},
		{"obsidian_append", `{"path":"work/missing.md","content":"x"}`},
		{"obsidian_create", `{"path":"work/a.txt","content":"x"}`},
		{"obsidian_create", `{"path":"work/big.md","content":"` + strings.Repeat("x", 300<<10) + `"}`},
	} {
		if _, err := runTool(t, o, ctx, c, args.tool, args.args); err == nil {
			t.Errorf("%s %.60s accepted", args.tool, args.args)
		}
	}
	mustRun(t, o, ctx, c, "obsidian_create", `{"path":"work/new.md","content":"first"}`)
	mustRun(t, o, ctx, c, "obsidian_append", `{"path":"work/new.md","content":"second\n"}`)
	if got := mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/new.md"}`); !strings.Contains(got, "\n\nfirst\nsecond\n") {
		t.Fatalf("append:\n%s", got)
	}
	if _, _, w := o.Status("u1"); w == nil || !*w {
		t.Fatal("a successful push did not mark the vault writable")
	}
}

func TestNotConnected(t *testing.T) {
	o := New(t.TempDir(), 1, nil)
	if _, err := runTool(t, o, context.Background(), tools.Creds{}, "obsidian_list", `{}`); err != tools.ErrNotConnected {
		t.Fatalf("got %v", err)
	}
}

// Review: fetches must dial the address resolved for this call, not the one saved at clone time.
func TestEndpointChangeIsFollowed(t *testing.T) {
	o, c, _ := testVault(t)
	ctx := context.Background()
	mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/b.md"}`)
	// The same repository answering at another address: a copy of it with one more commit.
	bareA := strings.TrimPrefix(c["test_url"], "vktest://local")
	bareB := filepath.Join(t.TempDir(), "vault.git")
	if err := os.CopyFS(bareB, os.DirFS(bareA)); err != nil {
		t.Fatal(err)
	}
	urlB := "vktest://local" + bareB
	work := t.TempDir()
	g, err := git.PlainClone(work, false, &git.CloneOptions{URL: urlB})
	if err != nil {
		t.Fatal(err)
	}
	commitFile(t, g, work, "work/b.md", "# B\nserved from the new address\n")
	if err := g.Push(&git.PushOptions{}); err != nil {
		t.Fatal(err)
	}
	o.endpoint = func(context.Context, tools.Creds) (string, transport.AuthMethod, error) { return urlB, nil, nil }
	if out := mustRun(t, o, ctx, c, "obsidian_read", `{"path":"work/b.md"}`); !strings.Contains(out, "served from the new address") {
		t.Fatalf("read still used the old address:\n%s", out)
	}
}

// Review: a write must refuse a symlinked note before reading through it. A link
// to a FIFO stands in for /dev/zero: reading through it never ends.
func TestWriteRefusesSymlinkBeforeReading(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no mkfifo here:", err)
	}
	url, _ := newRemote(t, vaultFiles)
	// go-git keeps absolute link targets inside the clone, so escape with a relative one.
	addSymlink(t, url, "work/d.md", strings.Repeat("../", 40)+strings.TrimPrefix(fifo, "/"))
	o := New(t.TempDir(), 10<<20, nil)
	o.endpoint = func(context.Context, tools.Creds) (string, transport.AuthMethod, error) { return url, nil, nil }
	c := tools.Creds{"user": "u1", "email": "rahmad@example.com", "branch": "master"}
	done := make(chan error, 1)
	go func() {
		_, err := runTool(t, o, context.Background(), c, "obsidian_append", `{"path":"work/d.md","content":"x"}`)
		done <- err
	}()
	select {
	case err := <-done:
		if !tools.IsRefusal(err) {
			t.Fatalf("got %v, want a refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("append read through the symlink and never returned")
	}
}

// Review: a call waiting for a busy vault gives up when its own time runs out.
func TestBusyVaultGivesUp(t *testing.T) {
	o, c, _ := testVault(t)
	p := o.person("u1")
	p.lock <- struct{}{}
	defer func() { <-p.lock }()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := runTool(t, o, ctx, c, "obsidian_list", `{}`)
	if err == nil || !strings.Contains(err.Error(), "busy") || time.Since(start) > 2*time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}

// Minor: errors never show where vaults live on the server.
func TestErrorsHideServerPaths(t *testing.T) {
	o, c, _ := testVault(t)
	_, err := runTool(t, o, context.Background(), c, "obsidian_list", `{"path":"work/a.md"}`)
	if err == nil || strings.Contains(err.Error(), o.dir) || !strings.Contains(err.Error(), "work/a.md") {
		t.Fatalf("got %v", err)
	}
}

// Minor: a call whose credentials were loaded before Disconnect does nothing after it.
func TestCallAfterForgetIsNotConnected(t *testing.T) {
	o, c, _ := testVault(t)
	c["connected_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	mustRun(t, o, context.Background(), c, "obsidian_list", `{}`)
	if err := o.Forget("u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := runTool(t, o, context.Background(), c, "obsidian_create", `{"path":"work/late.md","content":"x"}`); err != tools.ErrNotConnected {
		t.Fatalf("got %v, want ErrNotConnected", err)
	}
	if _, err := os.Stat(filepath.Join(o.dir, "u1")); !os.IsNotExist(err) {
		t.Fatal("the clone came back after Forget")
	}
	c["connected_at"] = time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano) // connected again later
	mustRun(t, o, context.Background(), c, "obsidian_list", `{}`)
}

// Minor: cutting text never splits a character.
func TestCutKeepsUTF8(t *testing.T) {
	if got := cut("aé", 2); !utf8.ValidString(got) {
		t.Fatalf("cut split a character: %q", got)
	}
	o, c, push := testVault(t)
	push("work/long.md", "x"+strings.Repeat("é", 60000))
	out := mustRun(t, o, context.Background(), c, "obsidian_read", `{"path":"work/long.md"}`)
	if !utf8.ValidString(out) || !strings.Contains(out, "[cut: note is") {
		t.Fatal("read cut a note inside a character")
	}
}

// A new Obsidian user connects a repository they just made: valetkey makes the first commit.
func TestFinishSeedsEmptyRepository(t *testing.T) {
	url := newEmptyRemote(t)
	o := New(t.TempDir(), 10<<20, nil)
	o.endpoint = func(context.Context, tools.Creds) (string, transport.AuthMethod, error) { return url, nil, nil }
	o.maxAge = 0
	c, err := o.Finish(context.Background(), tools.Creds{"user": "u1", "email": "rahmad@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if c["branch"] != "main" {
		t.Fatalf("branch %q, want main", c["branch"])
	}
	out := mustRun(t, o, context.Background(), c, "obsidian_list", `{}`)
	if !strings.Contains(out, "index.md") {
		t.Fatalf("list after seeding:\n%s", out)
	}
	g, err := git.PlainOpen(strings.TrimPrefix(url, "vktest://local"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := g.Reference("refs/heads/main", true)
	if err != nil {
		t.Fatal(err)
	}
	commit, _ := g.CommitObject(ref.Hash())
	if _, err := commit.File(".gitignore"); err != nil {
		t.Fatal("the first commit has no .gitignore")
	}
	if commit.Author.Email != "rahmad@example.com" || commit.Committer.Name != "valetkey" {
		t.Fatalf("author %v committer %v", commit.Author, commit.Committer)
	}
	mustRun(t, o, context.Background(), c, "obsidian_create", `{"path":"first.md","content":"hello"}`)
}
