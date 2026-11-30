package obsidian

import (
	"slices"
	"testing"
)

func TestParseLinks(t *testing.T) {
	md := "See [[Note]] and [[a/Other|alias]] and [[Note#Heading]] again.\n" +
		"Markdown [text](a/b.md) and [spaced](a%20b.md) and [web](https://example.com/x.md).\n" +
		"An image ![[pic.png]] and an embedded note ![[Embedded]].\n" +
		"Inline `[[NotALink]]` code.\n" +
		"```\n[[InFence]]\n[x](fence.md)\n```\n" +
		"Last [[Tail]]"
	want := []string{"Note", "a/Other", "a/b.md", "a b.md", "Embedded", "Tail"}
	if got := parseLinks(md); !slices.Equal(got, want) {
		t.Fatalf("parseLinks = %q\nwant        %q", got, want)
	}
}

func TestResolveLink(t *testing.T) {
	notes := []string{"index.md", "work/Index.md", "work/a.md", "work/sub/b.md", "a b.md", "Note.md"}
	cases := []struct {
		from, target string
		want         []string
	}{
		{"x.md", "index", []string{"index.md", "work/Index.md"}}, // bare name, any folder, case-insensitive
		{"x.md", "Note", []string{"Note.md"}},
		{"x.md", "work/a", []string{"work/a.md"}},            // folder path from the root
		{"x.md", "work/a.md", []string{"work/a.md"}},         // with extension
		{"work/a.md", "sub/b.md", []string{"work/sub/b.md"}}, // markdown link relative to the note's folder
		{"x.md", "a b.md", []string{"a b.md"}},
		{"x.md", "missing", nil},
	}
	for _, c := range cases {
		if got := resolveLink(notes, c.from, c.target); !slices.Equal(got, c.want) {
			t.Errorf("resolveLink(%q, %q) = %q, want %q", c.from, c.target, got, c.want)
		}
	}
}
