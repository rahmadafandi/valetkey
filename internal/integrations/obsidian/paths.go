package obsidian

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// cleanPath accepts a vault-relative path with "/" separators and refuses
// anything that could leave the vault or reach a hidden folder such as .git.
// The path is returned unchanged: comparison is exact and case-sensitive.
func cleanPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("path is empty")
	}
	if strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return "", fmt.Errorf("path %q must be relative to the vault and use / between folders", p)
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return "", fmt.Errorf("path %q has an empty folder name", p)
		case strings.HasPrefix(seg, "."):
			return "", fmt.Errorf("path %q names a hidden file or folder, or ..", p)
		}
	}
	return p, nil
}

// cleanFolder is cleanPath for a folder: "" is the vault root and one trailing "/" is dropped.
func cleanFolder(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if p != "/" {
		p = strings.TrimSuffix(p, "/")
	}
	return cleanPath(p)
}

// cleanNote is cleanPath for a note, which must end in .md.
func cleanNote(p string) (string, error) {
	p, err := cleanPath(p)
	if err != nil {
		return "", err
	}
	if !strings.HasSuffix(p, ".md") {
		return "", fmt.Errorf("path %q is not a note; notes end in .md", p)
	}
	return p, nil
}

// noSymlink refuses rel when it, or a folder on the way to it, is a symbolic
// link: a link committed to the vault could point anywhere on the server. A
// path that does not exist yet passes.
func noSymlink(root, rel string) error {
	cur := root
	for _, seg := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, seg)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link, which valetkey does not follow", rel)
		}
	}
	return nil
}

// inScope reports whether rel is a scope entry or sits under one. Entries
// ending in "/" are folders; others are single notes. "/" is the whole vault.
func inScope(scope []string, rel string) bool {
	for _, e := range scope {
		if e == "/" || strings.HasSuffix(e, "/") && strings.HasPrefix(rel, e) || rel == e {
			return true
		}
	}
	return false
}

// leadsInto reports whether folder is a strict ancestor of a scope entry, so
// listing it may show the way to what the token can reach.
func leadsInto(scope []string, folder string) bool {
	prefix := folder + "/"
	if folder == "" {
		prefix = ""
	}
	for _, e := range scope {
		if strings.HasPrefix(e, prefix) && e != prefix {
			return true
		}
	}
	return false
}
