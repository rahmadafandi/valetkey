package obsidian

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	fenceRe  = regexp.MustCompile("(?s)```.*?```")
	inlineRe = regexp.MustCompile("`[^`\n]*`")
	// A wikilink ([[target#heading|alias]], optionally embedded with !) or a markdown link.
	linkRe = regexp.MustCompile(`(!?)\[\[([^\]|#]+)[^\]]*\]\]|\[[^\]]*\]\(([^)\s]+)\)`)
)

// parseLinks returns the notes md links to, in order, without duplicates:
// wikilink targets without heading or alias, and markdown links to .md files.
// Code, external URLs and embedded files other than notes are ignored.
func parseLinks(md string) []string {
	md = fenceRe.ReplaceAllString(md, "")
	md = inlineRe.ReplaceAllString(md, "")
	var out []string
	for _, m := range linkRe.FindAllStringSubmatch(md, -1) {
		var target string
		switch {
		case m[2] != "":
			target = strings.TrimSpace(m[2])
			if ext := path.Ext(target); m[1] == "!" && ext != "" && ext != ".md" {
				continue
			}
		default:
			raw := m[3]
			if strings.Contains(raw, "://") || !strings.HasSuffix(strings.ToLower(raw), ".md") {
				continue
			}
			t, err := url.PathUnescape(raw)
			if err != nil {
				continue
			}
			target = t
		}
		if target != "" && !slices.Contains(out, target) {
			out = append(out, target)
		}
	}
	return out
}

// resolveLink finds the notes target names, as Obsidian would. A target with a
// folder is looked up from the vault root, then from the folder of the note
// that links. A bare name matches every note with that file name, ignoring case.
func resolveLink(notes []string, from, target string) []string {
	withExt := func(p string) []string {
		if strings.HasSuffix(p, ".md") {
			return []string{p}
		}
		return []string{p, p + ".md"}
	}
	find := func(cands []string) []string {
		var out []string
		for _, c := range cands {
			if slices.Contains(notes, c) && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
		return out
	}
	if strings.Contains(target, "/") {
		if got := find(withExt(target)); len(got) > 0 {
			return got
		}
		return find(withExt(path.Join(path.Dir(from), target)))
	}
	name := strings.ToLower(strings.TrimSuffix(target, ".md"))
	var out []string
	for _, n := range notes {
		if strings.ToLower(strings.TrimSuffix(path.Base(n), ".md")) == name {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}
