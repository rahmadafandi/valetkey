package obsidian

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func testRepo(t *testing.T, url string) *repo {
	t.Helper()
	var last time.Time
	return &repo{dir: filepath.Join(t.TempDir(), "clone"), url: url, branch: "master", max: 10 << 20, last: &last}
}

func readFile(t *testing.T, r *repo, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDefaultBranch(t *testing.T) {
	url, _ := newRemote(t, nil)
	b, err := defaultBranch(context.Background(), url, nil)
	if err != nil || b != "master" {
		t.Fatalf("defaultBranch = %q, %v", b, err)
	}
}

func TestEnsureAndRefresh(t *testing.T) {
	ctx := context.Background()
	url, push := newRemote(t, nil)
	r := testRepo(t, url)
	if err := r.refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r, "index.md"); got != "# Index\n" {
		t.Fatalf("index.md = %q", got)
	}
	push("work/a.md", "from obsidian\n")
	if err := r.refresh(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "work/a.md")); err == nil {
		t.Fatal("a refresh within maxAge fetched")
	}
	if err := r.refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r, "work/a.md"); got != "from obsidian\n" {
		t.Fatalf("work/a.md = %q", got)
	}
}

func TestEnsureRebuildsMissingClone(t *testing.T) {
	ctx := context.Background()
	url, _ := newRemote(t, nil)
	r := testRepo(t, url)
	if err := r.refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(r.dir)
	if err := r.refresh(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r, "index.md"); got != "# Index\n" {
		t.Fatalf("rebuilt clone index.md = %q", got)
	}
}

func TestEnsureSizeCap(t *testing.T) {
	url, _ := newRemote(t, map[string]string{"big.md": strings.Repeat("x", 2<<20)})
	r := testRepo(t, url)
	r.max = 1 << 20
	err := r.ensure(context.Background())
	if err == nil || !strings.Contains(err.Error(), "MB") {
		t.Fatalf("got %v, want a size error", err)
	}
	if _, err := os.Stat(r.dir); !os.IsNotExist(err) {
		t.Fatal("an oversized clone was kept")
	}
}

func headCommit(t *testing.T, url string) (author, committer, msg string) {
	t.Helper()
	g, err := git.PlainOpen(strings.TrimPrefix(url, "vktest://local"))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := g.Reference(plumbing.NewBranchReferenceName("master"), true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := g.CommitObject(ref.Hash())
	if err != nil {
		t.Fatal(err)
	}
	return c.Author.Name + " <" + c.Author.Email + ">", c.Committer.Name + " <" + c.Committer.Email + ">", c.Message
}

func create(content string) func([]byte, bool) ([]byte, error) {
	return func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, tools.Refuse("exists")
		}
		return []byte(content), nil
	}
}

func TestWriteCommitsAndPushes(t *testing.T) {
	url, _ := newRemote(t, nil)
	r := testRepo(t, url)
	a := author{Email: "rahmad@example.com", Caller: "office-agent"}
	if _, err := r.write(context.Background(), "work/a.md", a, "obsidian_create", create("hello\n")); err != nil {
		t.Fatal(err)
	}
	au, co, msg := headCommit(t, url)
	if au != "rahmad <rahmad@example.com>" || co != "valetkey <rahmad@example.com>" {
		t.Fatalf("author %q committer %q", au, co)
	}
	if msg != "obsidian_create: work/a.md\n\nValetkey-Caller: office-agent\n" {
		t.Fatalf("message %q", msg)
	}
}

func TestWriteRetriesOnMovedRemote(t *testing.T) {
	ctx := context.Background()
	url, push := newRemote(t, map[string]string{"work/a.md": "one\n"})
	r := testRepo(t, url)
	a := author{Email: "rahmad@example.com"}
	moved := false
	r.beforePush = func() {
		if !moved {
			moved = true
			push("other.md", "owner wrote this\n")
		}
	}
	appendTwo := func(cur []byte, exists bool) ([]byte, error) { return append(cur, "two\n"...), nil }
	if _, err := r.write(ctx, "work/a.md", a, "obsidian_append", appendTwo); err != nil {
		t.Fatal(err)
	}
	if err := r.refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if readFile(t, r, "work/a.md") != "one\ntwo\n" || readFile(t, r, "other.md") != "owner wrote this\n" {
		t.Fatal("the retry lost one of the two changes")
	}

	// The owner edits the same note between the agent's read and its write:
	// the precondition fails on the retry and the owner's edit stays.
	moved = false
	r.beforePush = func() {
		if !moved {
			moved = true
			push("work/a.md", "owner edit\n")
		}
	}
	onlyIfUnchanged := func(cur []byte, exists bool) ([]byte, error) {
		if string(cur) != "one\ntwo\n" {
			return nil, tools.Refuse("the note changed; read the note again")
		}
		return []byte("agent edit\n"), nil
	}
	_, err := r.write(ctx, "work/a.md", a, "obsidian_replace", onlyIfUnchanged)
	if !tools.IsRefusal(err) {
		t.Fatalf("got %v, want a refusal", err)
	}
	if err := r.refresh(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, r, "work/a.md"); got != "owner edit\n" {
		t.Fatalf("work/a.md = %q, want the owner's edit", got)
	}
}

func TestFailedWriteLeavesNoFile(t *testing.T) {
	url, _ := newRemote(t, nil)
	r := testRepo(t, url)
	refuse := func([]byte, bool) ([]byte, error) { return nil, tools.Refuse("no") }
	if _, err := r.write(context.Background(), "new.md", author{Email: "a@b.c"}, "obsidian_create", refuse); err == nil {
		t.Fatal("refusal ignored")
	}
	if _, err := os.Stat(filepath.Join(r.dir, "new.md")); !os.IsNotExist(err) {
		t.Fatal("a refused write left a file behind")
	}
}

// Review: when the push and the cleanup both fail (the git host went away mid
// write), the push's error is what the agent sees, and the next read fetches
// again instead of showing the unpushed note.
func TestFailedWriteForcesNextFetch(t *testing.T) {
	url, _ := newRemote(t, nil)
	r := testRepo(t, url)
	r.beforePush = func() { os.RemoveAll(strings.TrimPrefix(url, "vktest://local")) }
	_, err := r.write(context.Background(), "new.md", author{Email: "a@b.c"}, "obsidian_create", create("unpushed\n"))
	if err == nil || !strings.Contains(err.Error(), "push") {
		t.Fatalf("got %v, want the push's own error", err)
	}
	if !r.last.IsZero() {
		t.Fatal("a failed write left the clone marked fresh, so reads would show the unpushed note")
	}
}

// Minor: the size cap also holds when a vault grows after it was cloned.
func TestSizeCapAfterFetch(t *testing.T) {
	url, push := newRemote(t, nil)
	r := testRepo(t, url)
	r.max = 1 << 20
	if err := r.refresh(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	push("big.md", strings.Repeat("x", 2<<20))
	if err := r.refresh(context.Background(), 0); err == nil || !strings.Contains(err.Error(), "MB") {
		t.Fatalf("got %v, want a size error", err)
	}
	if _, err := os.Stat(r.dir); !os.IsNotExist(err) {
		t.Fatal("an oversized clone was kept")
	}
}
