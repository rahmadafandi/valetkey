package web

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

func TestImageUpload(t *testing.T) {
	e := newEnv(t)
	d := &TokenDraft{Web: e.web}
	tool := d.Tools()[1]
	if tool.Name != "valetkey_image_upload" || tool.Destructive || !tool.Unscoped {
		t.Fatalf("tool: %+v", tool)
	}
	ctx := tools.WithUser(context.Background(), e.user.ID)
	slot := func() string {
		t.Helper()
		out, err := tool.Run(ctx, nil, []byte(`{}`))
		i := strings.Index(out, e.url+"/uploads/")
		if err != nil || i < 0 {
			t.Fatalf("tool: %q %v", out, err)
		}
		return strings.Fields(out[i:])[0]
	}
	// Neither request carries a sign-in: the address is the whole key, for the uploader and for Google alike.
	do := func(method, to string, body []byte) (*http.Response, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, to, bytes.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp, got
	}
	png := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 64)...)

	to := slot()
	if resp, _ := do("GET", to, nil); resp.StatusCode != 404 {
		t.Errorf("before the upload: %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", to, []byte("<html><script>alert(1)</script></html>")); resp.StatusCode != 415 {
		t.Errorf("a page was taken as an image: %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", to, bytes.Repeat([]byte{1}, maxImage+1)); resp.StatusCode != 413 {
		t.Errorf("an oversized upload: %d", resp.StatusCode)
	}
	// A refused upload leaves the address free for a right one.
	if resp, _ := do("PUT", to, png); resp.StatusCode != 201 {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	resp, got := do("GET", to, nil)
	if resp.StatusCode != 200 || !bytes.Equal(got, png) || resp.Header.Get("Content-Type") != "image/png" ||
		resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("fetch: %d %v %d bytes", resp.StatusCode, resp.Header, len(got))
	}
	if resp, _ := do("PUT", to, png); resp.StatusCode != 404 {
		t.Errorf("a second upload: %d", resp.StatusCode)
	}
	if resp, _ := do("PUT", e.url+"/uploads/nosuchaddress", png); resp.StatusCode != 404 {
		t.Errorf("an unknown address: %d", resp.StatusCode)
	}

	if _, err := tool.Run(context.Background(), nil, []byte(`{}`)); err == nil {
		t.Error("an address was opened for nobody")
	}
	for i := 1; i < maxImages; i++ {
		slot()
	}
	if _, err := tool.Run(ctx, nil, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "minutes") {
		t.Errorf("one address too many: %v", err)
	}
}
