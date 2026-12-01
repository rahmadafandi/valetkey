package obsidian

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func (o *Obsidian) ScopeKey() string { return "obsidian" }

// ParseScope reads one folder or note path, or a list of them. Folders are
// stored with a trailing "/", so "work" never matches "work-old/". The entry
// "/" is the whole vault, which a token only reaches when it says so.
func (o *Obsidian) ParseScope(raw json.RawMessage) (any, error) {
	list, err := tools.StringOrList(raw)
	if err != nil {
		return nil, errors.New(`expected a folder or note path such as "work/" or "work/index.md", or a list of them`)
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s == "/" {
			out = append(out, s)
			continue
		}
		if strings.HasSuffix(s, ".md") {
			p, err := cleanNote(s)
			if err != nil {
				return nil, err
			}
			out = append(out, p)
			continue
		}
		f, err := cleanFolder(s)
		if err != nil {
			return nil, err
		}
		if f == "" {
			return nil, errors.New(`an empty scope entry reaches nothing; name folders or notes, or "/" for the whole vault`)
		}
		out = append(out, f+"/")
	}
	return out, nil
}

// CheckScope refuses a call whose path is outside the scope. Search and
// listing without a path pass here; their Run keeps only what is in scope.
func (o *Obsidian) CheckScope(scope any, tool string, args json.RawMessage) error {
	allowed := scope.([]string)
	var a struct {
		Path string `json:"path"`
	}
	json.Unmarshal(args, &a)
	refuse := func(p string) error {
		return tools.Refuse("%s: %s is outside this token's scope; it reaches %s", tool, p, strings.Join(allowed, ", "))
	}
	switch tool {
	case "obsidian_search", "obsidian_list":
		if a.Path == "" {
			return nil
		}
		f, err := cleanFolder(a.Path)
		if err != nil {
			return err
		}
		if inScope(allowed, f+"/") || tool == "obsidian_list" && leadsInto(allowed, f) {
			return nil
		}
		return refuse(f)
	default:
		p, err := cleanPath(a.Path)
		if err != nil {
			return err
		}
		if !inScope(allowed, p) {
			return refuse(p)
		}
		return nil
	}
}
