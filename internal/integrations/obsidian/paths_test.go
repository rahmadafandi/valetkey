package obsidian

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanPath(t *testing.T) {
	for _, p := range []string{"a.md", "projects/halwa/notes.md", "Daily 2026.md", "folder"} {
		if _, err := cleanPath(p); err != nil {
			t.Errorf("cleanPath(%q) = %v, want ok", p, err)
		}
	}
	for _, p := range []string{"/a.md", "../a.md", "a/../b.md", "a//b.md", `a\b.md`, "a\x00.md",
		".obsidian/app.json", "x/.git/config", ".trash/a.md", "", "a/", "./a.md"} {
		if _, err := cleanPath(p); err == nil {
			t.Errorf("cleanPath(%q) accepted", p)
		}
	}
}

func TestCleanNote(t *testing.T) {
	if _, err := cleanNote("work/a.md"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a.txt", "folder/", "folder", ".md"} {
		if _, err := cleanNote(p); err == nil {
			t.Errorf("cleanNote(%q) accepted", p)
		}
	}
}

func TestCleanFolder(t *testing.T) {
	for in, want := range map[string]string{"": "", "work": "work", "work/": "work", "a/b/": "a/b"} {
		got, err := cleanFolder(in)
		if err != nil || got != want {
			t.Errorf("cleanFolder(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, p := range []string{"/", "../x", "work//", ".git"} {
		if _, err := cleanFolder(p); err == nil {
			t.Errorf("cleanFolder(%q) accepted", p)
		}
	}
}

func TestNoSymlink(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "real"), 0o755)
	os.WriteFile(filepath.Join(root, "real", "a.md"), []byte("x"), 0o644)
	os.Symlink("/etc", filepath.Join(root, "link"))
	os.Symlink("/etc/passwd", filepath.Join(root, "b.md"))
	if err := noSymlink(root, "real/a.md"); err != nil {
		t.Errorf("real/a.md: %v", err)
	}
	if err := noSymlink(root, "real/missing.md"); err != nil {
		t.Errorf("a missing file is not a symlink: %v", err)
	}
	for _, p := range []string{"link/passwd", "b.md", "link"} {
		if err := noSymlink(root, p); err == nil {
			t.Errorf("noSymlink(%q) accepted a symlink", p)
		}
	}
}

func TestInScope(t *testing.T) {
	s := []string{"projects/halwa/", "shared/index.md"}
	for _, p := range []string{"projects/halwa/a.md", "projects/halwa/x/y.md", "shared/index.md"} {
		if !inScope(s, p) {
			t.Errorf("inScope(%q) = false", p)
		}
	}
	for _, p := range []string{"projects/halwa-old/a.md", "projects/a.md", "shared/other.md", "Projects/halwa/a.md", "projects/halwa"} {
		if inScope(s, p) {
			t.Errorf("inScope(%q) = true", p)
		}
	}
	for folder, want := range map[string]bool{"": true, "projects": true, "shared": true, "private": false, "projects/halwa-old": false, "projects/halwa": false} {
		if got := leadsInto(s, folder); got != want {
			t.Errorf("leadsInto(%q) = %v, want %v", folder, got, want)
		}
	}
}
