package obsidian

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

// repo is one person's clone. The clone is a cache of the remote: it never
// keeps local commits between calls, so resetting it to the remote loses nothing.
// Callers hold the person's lock for every call.
type repo struct {
	dir    string
	url    string
	auth   transport.AuthMethod
	branch string
	max    int64      // bytes the clone may take on disk
	last   *time.Time // last fetch, owned by the caller with the lock

	beforePush func() // test hook, nil in production
}

type author struct{ Email, Caller string }

var errReadOnly = tools.Refuse("this vault's deploy key is read-only; give it write access in the repository's deploy key settings")

func (r *repo) ref() plumbing.ReferenceName { return plumbing.NewBranchReferenceName(r.branch) }
func (r *repo) remoteRef() plumbing.ReferenceName {
	return plumbing.NewRemoteReferenceName("origin", r.branch)
}

// ensure clones the vault when the directory holds none, such as after the
// container was recreated without its volume.
func (r *repo) ensure(ctx context.Context) error {
	if _, err := git.PlainOpen(r.dir); err == nil {
		return nil
	}
	os.RemoveAll(r.dir)
	if err := os.MkdirAll(filepath.Dir(r.dir), 0o700); err != nil {
		return err
	}
	_, err := git.PlainCloneContext(ctx, r.dir, false, &git.CloneOptions{
		URL: r.url, Auth: r.auth, ReferenceName: r.ref(), SingleBranch: true,
	})
	if err != nil {
		os.RemoveAll(r.dir)
		return fmt.Errorf("could not clone the vault: %w", err)
	}
	if err := r.checkSize(); err != nil {
		return err
	}
	*r.last = time.Now()
	return nil
}

func dirSize(dir string) int64 {
	var n int64
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// refresh brings the clone to the remote's branch when the last fetch is older than maxAge.
func (r *repo) refresh(ctx context.Context, maxAge time.Duration) error {
	if err := r.ensure(ctx); err != nil {
		return err
	}
	if maxAge > 0 && time.Since(*r.last) < maxAge {
		return nil
	}
	return r.reset(ctx)
}

// reset fetches and puts the work tree exactly at the remote branch, dropping
// any file a failed write left behind.
func (r *repo) reset(ctx context.Context) error {
	g, err := git.PlainOpen(r.dir)
	if err != nil {
		return err
	}
	// Drop any local commit before fetching: go-git offers local commits to the
	// server as ones it already has, and a commit the server never saw fails the fetch.
	if known, err := g.Reference(r.remoteRef(), true); err == nil {
		if err := g.Storer.SetReference(plumbing.NewHashReference(r.ref(), known.Hash())); err != nil {
			return err
		}
	}
	spec := config.RefSpec("+" + r.ref().String() + ":" + r.remoteRef().String())
	// RemoteURL: dial the address resolved for this call, not the one saved at clone time.
	err = g.FetchContext(ctx, &git.FetchOptions{RemoteURL: r.url, Auth: r.auth, RefSpecs: []config.RefSpec{spec}, Force: true})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		return fmt.Errorf("could not fetch the vault: %w", err)
	}
	head, err := g.Reference(r.remoteRef(), true)
	if err != nil {
		return err
	}
	wt, err := g.Worktree()
	if err != nil {
		return err
	}
	if err := wt.Reset(&git.ResetOptions{Commit: head.Hash(), Mode: git.HardReset}); err != nil {
		return err
	}
	if err := wt.Clean(&git.CleanOptions{Dir: true}); err != nil {
		return err
	}
	if err := r.checkSize(); err != nil {
		return err
	}
	*r.last = time.Now()
	return nil
}

// checkSize drops a clone over the cap, whether it was too big at clone time or grew since.
func (r *repo) checkSize() error {
	if size := dirSize(r.dir); size > r.max {
		os.RemoveAll(r.dir)
		*r.last = time.Time{}
		return fmt.Errorf("the vault takes %d MB, more than the %d MB valetkey keeps", size>>20, r.max>>20)
	}
	return nil
}

// write changes one note and pushes it. apply gets the note as it is on the
// remote and returns the new content, or a refusal. When the remote moved
// before the push, write starts again from the remote once, so apply checks
// its preconditions against what is really there.
func (r *repo) write(ctx context.Context, rel string, a author, tool string,
	apply func(current []byte, exists bool) ([]byte, error)) ([]byte, error) {
	if err := r.refresh(ctx, 0); err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		out, err := r.writeOnce(ctx, rel, a, tool, apply, attempt == 0)
		if err == nil {
			return out, nil
		}
		// Never let a later read see what was not pushed: mark the clone stale and
		// clean it up even when the call's own time has run out.
		*r.last = time.Time{}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		rerr := r.reset(cctx)
		cancel()
		if rerr != nil {
			return nil, err
		}
		switch {
		case !moved(err):
			return nil, err
		case attempt > 0:
			return nil, tools.Refuse("%s: the vault kept changing while writing %s; read the note again and retry", tool, rel)
		}
	}
}

func moved(err error) bool {
	s := err.Error()
	return strings.Contains(s, "non-fast-forward") || strings.Contains(s, "fetch first")
}

func (r *repo) writeOnce(ctx context.Context, rel string, a author, tool string,
	apply func([]byte, bool) ([]byte, error), first bool) ([]byte, error) {
	full := filepath.Join(r.dir, filepath.FromSlash(rel))
	// Before reading: a committed link could point at /dev/zero or a FIFO and never end.
	if err := noSymlink(r.dir, rel); err != nil {
		return nil, tools.Refuse("%s: %v", tool, err)
	}
	cur, err := os.ReadFile(full)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out, err := apply(cur, exists)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, out, 0o644); err != nil {
		return nil, err
	}
	g, err := git.PlainOpen(r.dir)
	if err != nil {
		return nil, err
	}
	wt, err := g.Worktree()
	if err != nil {
		return nil, err
	}
	if _, err := wt.Add(rel); err != nil {
		return nil, err
	}
	now := time.Now()
	name, _, _ := strings.Cut(a.Email, "@")
	msg := fmt.Sprintf("%s: %s\n\nValetkey-Caller: %s\n", tool, rel, a.Caller)
	if _, err := wt.Commit(msg, &git.CommitOptions{
		Author:    &object.Signature{Name: name, Email: a.Email, When: now},
		Committer: &object.Signature{Name: "valetkey", Email: a.Email, When: now},
	}); err != nil {
		return nil, err
	}
	if first && r.beforePush != nil {
		r.beforePush()
	}
	err = g.PushContext(ctx, &git.PushOptions{RemoteURL: r.url, Auth: r.auth, RemoteName: "origin",
		RefSpecs: []config.RefSpec{config.RefSpec(r.ref().String() + ":" + r.ref().String())}})
	switch {
	case err == nil:
		return out, nil
	case moved(err):
		return nil, err
	case readOnly(err):
		return nil, errReadOnly
	default:
		return nil, fmt.Errorf("could not push to the vault: %w", err)
	}
}

func readOnly(err error) bool {
	if errors.Is(err, transport.ErrAuthorizationFailed) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "read only") || strings.Contains(s, "read-only") || strings.Contains(s, "write access")
}

// errEmptyRepo marks a repository with no commits yet, such as one just made on GitHub.
var errEmptyRepo = errors.New("the repository is empty")

// starterFiles are the first commit valetkey makes in an empty repository: an
// index note to start from, and Obsidian's per-device layout files kept out of git.
var starterFiles = map[string]string{
	"index.md":   "---\ndescription: where to start\n---\n# Index\n\nLink the main notes of each topic from here.\n",
	".gitignore": ".obsidian/workspace.json\n.obsidian/workspace-mobile.json\n.trash/\n",
}

// seed makes the first commit of an empty repository on branch main and pushes it.
func seed(ctx context.Context, url string, auth transport.AuthMethod, email string) error {
	dir, err := os.MkdirTemp("", "valetkey-seed-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	main := plumbing.NewBranchReferenceName("main")
	g, err := git.PlainInitWithOptions(dir, &git.PlainInitOptions{InitOptions: git.InitOptions{DefaultBranch: main}})
	if err != nil {
		return err
	}
	if _, err := g.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		return err
	}
	wt, err := g.Worktree()
	if err != nil {
		return err
	}
	for name, content := range starterFiles {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return err
		}
		if _, err := wt.Add(name); err != nil {
			return err
		}
	}
	now := time.Now()
	name, _, _ := strings.Cut(email, "@")
	if _, err := wt.Commit("Start the vault\n\nValetkey-Caller: connect page\n", &git.CommitOptions{
		Author:    &object.Signature{Name: name, Email: email, When: now},
		Committer: &object.Signature{Name: "valetkey", Email: email, When: now},
	}); err != nil {
		return err
	}
	err = g.PushContext(ctx, &git.PushOptions{Auth: auth, RemoteName: "origin",
		RefSpecs: []config.RefSpec{config.RefSpec(main.String() + ":" + main.String())}})
	if err != nil && readOnly(err) {
		return errors.New("the repository is empty and the deploy key is read-only; allow write access so valetkey can make the first commit, or push one yourself")
	}
	return err
}

// defaultBranch asks the remote which branch its HEAD names.
func defaultBranch(ctx context.Context, url string, auth transport.AuthMethod) (string, error) {
	rem := git.NewRemote(nil, &config.RemoteConfig{Name: "origin", URLs: []string{url}})
	refs, err := rem.ListContext(ctx, &git.ListOptions{Auth: auth})
	if errors.Is(err, transport.ErrEmptyRemoteRepository) {
		return "", errEmptyRepo
	}
	if err != nil {
		return "", err
	}
	var head *plumbing.Reference
	var branches []string
	for _, ref := range refs {
		switch {
		case ref.Name() == plumbing.HEAD:
			head = ref
		case ref.Name().IsBranch():
			branches = append(branches, ref.Name().Short())
		}
	}
	if len(branches) == 0 {
		return "", errEmptyRepo
	}
	// HEAD may name a branch that does not exist, such as a repository whose
	// default branch is set to main but whose first push was another branch.
	if head != nil && head.Type() == plumbing.SymbolicReference && slices.Contains(branches, head.Target().Short()) {
		return head.Target().Short(), nil
	}
	if head != nil && head.Type() == plumbing.HashReference {
		for _, ref := range refs {
			if ref.Name().IsBranch() && ref.Hash() == head.Hash() && slices.Contains([]string{"main", "master"}, ref.Name().Short()) {
				return ref.Name().Short(), nil
			}
		}
	}
	for _, pref := range []string{"main", "master"} {
		if slices.Contains(branches, pref) {
			return pref, nil
		}
	}
	if len(branches) == 1 {
		return branches[0], nil
	}
	return "", errors.New("could not tell which branch is the repository's default")
}
