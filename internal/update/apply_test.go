package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// fakeRelease serves a releases/latest answer whose adnesia.exe asset is body,
// advertised with the given digest (or none when digest == "").
func fakeRelease(t *testing.T, body []byte, digest string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases/latest":
			d := ""
			if digest != "" {
				d = fmt.Sprintf(`,"digest":"sha256:%s"`, digest)
			}
			fmt.Fprintf(w, `{"tag_name":"v1.0.0","html_url":"%s/rel","assets":[{"name":"README.md","browser_download_url":"%s/x","size":1},{"name":"Adnesia.exe","browser_download_url":"%s/dl/adnesia.exe","size":%d%s}]}`,
				srv.URL, srv.URL, srv.URL, len(body), d)
		case "/dl/adnesia.exe":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestApplyInstallsAndRelaunches(t *testing.T) {
	newExe := []byte("MZ-new-version-bytes")
	srv := fakeRelease(t, newExe, sha(newExe))
	defer srv.Close()

	dir := t.TempDir()
	exe := filepath.Join(dir, "adnesia.exe")
	if err := os.WriteFile(exe, []byte("MZ-old"), 0o755); err != nil {
		t.Fatal(err)
	}

	c := New("o", "r", "0.9.0", srv.URL, quiet())
	st := c.Check(context.Background())
	if !st.Available || !st.Installable {
		t.Fatalf("release should be installable: %+v", st)
	}
	relaunched := false
	if err := c.Apply(context.Background(), exe, func() error { relaunched = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if !relaunched {
		t.Error("relaunch not called")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != string(newExe) {
		t.Errorf("exe not replaced: %q", got)
	}
	old, _ := os.ReadFile(exe + ".old")
	if string(old) != "MZ-old" {
		t.Errorf("old exe should be kept as .old, got %q", old)
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Error(".new should not linger")
	}
	if s := c.Status(); s.Stage != "restarting" || s.Error != "" {
		t.Errorf("status after apply: %+v", s)
	}
	CleanupOld(exe)
	if _, err := os.Stat(exe + ".old"); !os.IsNotExist(err) {
		t.Error("CleanupOld should remove .old")
	}
}

func TestApplyRejectsBadDigestAndLeavesExeAlone(t *testing.T) {
	srv := fakeRelease(t, []byte("MZ-tampered"), sha([]byte("MZ-what-github-published")))
	defer srv.Close()
	dir := t.TempDir()
	exe := filepath.Join(dir, "adnesia.exe")
	_ = os.WriteFile(exe, []byte("MZ-old"), 0o755)

	c := New("o", "r", "0.9.0", srv.URL, quiet())
	c.Check(context.Background())
	err := c.Apply(context.Background(), exe, func() error { t.Error("must not relaunch"); return nil })
	if err == nil {
		t.Fatal("expected a SHA-256 mismatch error")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "MZ-old" {
		t.Errorf("exe must be untouched after a failed verify, got %q", got)
	}
	if _, err := os.Stat(exe + ".new"); !os.IsNotExist(err) {
		t.Error(".new should be cleaned up")
	}
	if s := c.Status(); s.Stage != "failed" || s.Error == "" {
		t.Errorf("status should report failure: %+v", s)
	}
}

func TestApplyRejectsNonExecutable(t *testing.T) {
	page := []byte("<html>not found</html>")
	srv := fakeRelease(t, page, sha(page))
	defer srv.Close()
	dir := t.TempDir()
	exe := filepath.Join(dir, "adnesia.exe")
	_ = os.WriteFile(exe, []byte("MZ-old"), 0o755)

	c := New("o", "r", "0.9.0", srv.URL, quiet())
	c.Check(context.Background())
	if err := c.Apply(context.Background(), exe, nil); err == nil {
		t.Fatal("an HTML page must not be installed as the exe")
	}
	got, _ := os.ReadFile(exe)
	if string(got) != "MZ-old" {
		t.Errorf("exe must be untouched, got %q", got)
	}
}

func TestApplyNeedsInstallableRelease(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v1.0.0","html_url":"u","assets":[]}`)) // no exe attached
	}))
	defer srv.Close()
	c := New("o", "r", "0.9.0", srv.URL, quiet())
	st := c.Check(context.Background())
	if !st.Available || st.Installable {
		t.Fatalf("available but not installable expected: %+v", st)
	}
	if err := c.Apply(context.Background(), filepath.Join(t.TempDir(), "x.exe"), nil); err == nil {
		t.Fatal("Apply must refuse without an exe asset")
	}
}
