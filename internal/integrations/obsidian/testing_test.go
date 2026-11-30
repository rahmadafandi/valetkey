package obsidian

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-git/go-billy/v5/osfs"
	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	"github.com/go-git/go-git/v5/plumbing/transport/server"
)

var installTestProtocol sync.Once

// newRemote makes a bare repository served in process as vktest://local/<path>,
// seeded with files, and returns its URL and a function that commits a file to
// it from elsewhere, the way the owner pushing from Obsidian would.
func newRemote(t *testing.T, files map[string]string) (url string, push func(path, content string)) {
	t.Helper()
	installTestProtocol.Do(func() {
		client.InstallProtocol("vktest", server.NewClient(server.NewFilesystemLoader(osfs.New("/"))))
	})
	bare := filepath.Join(t.TempDir(), "vault.git")
	if _, err := git.PlainInit(bare, true); err != nil {
		t.Fatal(err)
	}
	url = "vktest://local" + bare

	seed := t.TempDir()
	r, err := git.PlainInit(seed, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{url}}); err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		files = map[string]string{"index.md": "# Index\n"}
	}
	for p, c := range files {
		commitFile(t, r, seed, p, c)
	}
	if err := r.Push(&git.PushOptions{}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	push = func(path, content string) {
		mu.Lock()
		defer mu.Unlock()
		wt, _ := r.Worktree()
		if err := wt.Pull(&git.PullOptions{RemoteName: "origin"}); err != nil && err != git.NoErrAlreadyUpToDate {
			t.Fatal(err)
		}
		commitFile(t, r, seed, path, content)
		if err := r.Push(&git.PushOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return url, push
}

func commitFile(t *testing.T, r *git.Repository, dir, path, content string) {
	t.Helper()
	full := filepath.Join(dir, path)
	os.MkdirAll(filepath.Dir(full), 0o755)
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	wt, _ := r.Worktree()
	if _, err := wt.Add(path); err != nil {
		t.Fatal(err)
	}
	sig := &object.Signature{Name: "owner", Email: "owner@example.com", When: time.Now()}
	if _, err := wt.Commit("owner: "+path, &git.CommitOptions{Author: sig}); err != nil {
		t.Fatal(err)
	}
}

// newEmptyRemote is a bare repository with no commits, like a repository just made on GitHub.
func newEmptyRemote(t *testing.T) string {
	t.Helper()
	installTestProtocol.Do(func() {
		client.InstallProtocol("vktest", server.NewClient(server.NewFilesystemLoader(osfs.New("/"))))
	})
	bare := filepath.Join(t.TempDir(), "vault.git")
	if _, err := git.PlainInit(bare, true); err != nil {
		t.Fatal(err)
	}
	return "vktest://local" + bare
}
