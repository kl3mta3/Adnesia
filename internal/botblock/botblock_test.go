package botblock

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeBypass struct{ added []string }

func (f *fakeBypass) Add(p string) error { f.added = append(f.added, p); return nil }

const akamaiBody = `<HTML><HEAD>
<TITLE>Access Denied</TITLE>
</HEAD><BODY>
<H1>Access Denied</H1>
You don't have permission to access "http&#58;&#47;&#47;www&#46;lowes&#46;com&#47;" on this server.<P>
Reference&#32;&#35;18&#46;eab219b8&#46;1795111116&#46;c04b84d2
<P>https&#58;&#47;&#47;errors&#46;edgesuite&#46;net&#47;18&#46;eab219b8&#46;1795111116&#46;c04b84d2
</BODY></HTML>`

func docRequest(t *testing.T, rawurl string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", rawurl, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	return req
}

func response(req *http.Request, status int, body string, hdr ...string) *http.Response {
	h := http.Header{}
	for i := 0; i+1 < len(hdr); i += 2 {
		h.Set(hdr[i], hdr[i+1])
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAkamaiDenialBecomesInterstitial(t *testing.T) {
	g := New(Options{Bypass: &fakeBypass{}})
	req := docRequest(t, "https://www.lowes.com/pl/Tools?x=1")
	resp := response(req, 403, akamaiBody,
		"Server", "AkamaiGHost", "Content-Type", "text/html",
		"Content-Security-Policy", "default-src 'none'", "Cache-Control", "max-age=10")

	if !g.Inspect(req, resp) {
		t.Fatal("Akamai Access Denied document should be replaced")
	}
	body := readBody(t, resp)
	for _, want := range []string{
		"Akamai", "www.lowes.com", "Access Denied",
		"errors.edgesuite.net/18.eab219b8.1795111116.c04b84d2", // the site's own message, entities decoded
		`action="` + Path + `"`, g.token, "*.lowes.com",
		`value="https://www.lowes.com/pl/Tools?x=1"`, "Stop filtering lowes.com and reload",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("interstitial lacks %q", want)
		}
	}
	if strings.Contains(body, "<H1>") {
		t.Error("the site's HTML must be quoted as text, not kept as markup")
	}
	if resp.Header.Get("Content-Security-Policy") != "" {
		t.Error("the site's CSP must not apply to our page")
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || !resp.Close {
		t.Error("interstitial must be uncacheable and close the connection")
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Errorf("Content-Length %q for %d bytes", resp.Header.Get("Content-Length"), len(body))
	}
}

func TestAkamaiDenialGzipped(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(akamaiBody))
	_ = zw.Close()
	g := New(Options{})
	req := docRequest(t, "https://www.lowes.com/")
	resp := response(req, 403, buf.String(), "Server", "AkamaiGHost", "Content-Type", "text/html", "Content-Encoding", "gzip")
	if !g.Inspect(req, resp) {
		t.Fatal("compressed denial should be replaced too")
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Error("replaced body is plain; Content-Encoding must go")
	}
	if !strings.Contains(readBody(t, resp), "Access Denied") {
		t.Error("quote missing")
	}
}

func TestOrdinaryResponsesUntouched(t *testing.T) {
	g := New(Options{})
	req := docRequest(t, "https://www.lowes.com/")
	cases := map[string]*http.Response{
		"plain 403":          response(req, 403, "<html>nope</html>", "Content-Type", "text/html"),
		"akamai 200":         response(req, 200, akamaiBody, "Server", "AkamaiGHost", "Content-Type", "text/html"),
		"akamai 403 json":    response(req, 403, `{"e":1}`, "Server", "AkamaiGHost", "Content-Type", "application/json"),
		"akamai 403 no text": response(req, 403, "<html>geo blocked</html>", "Server", "AkamaiGHost", "Content-Type", "text/html"),
	}
	for name, resp := range cases {
		if g.Inspect(req, resp) {
			t.Errorf("%s: must not be replaced", name)
		}
		if resp.Close {
			t.Errorf("%s: untouched response must not be marked Close", name)
		}
	}
}

func TestSubresourceDenialNotReplaced(t *testing.T) {
	g := New(Options{})
	req, _ := http.NewRequest("GET", "https://www.lowes.com/api/x", nil)
	req.Header.Set("Sec-Fetch-Dest", "empty")
	resp := response(req, 403, akamaiBody, "Server", "AkamaiGHost", "Content-Type", "text/html")
	if g.Inspect(req, resp) {
		t.Fatal("an XHR cannot show our page; leave it alone")
	}
	if readBody(t, resp) != akamaiBody {
		t.Error("body must be intact")
	}
}

func TestCloudflareLoopDetection(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	g := New(Options{Now: func() time.Time { return now }})
	req := docRequest(t, "https://www.ziprecruiter.com/authn/login")
	challenge := func(r *http.Request) *http.Response {
		return response(r, 403, "<html><head><title>Just a moment...</title></head><body>Verifying you are human.</body></html>",
			"Cf-Mitigated", "challenge", "Content-Type", "text/html")
	}

	if g.Inspect(req, challenge(req)) {
		t.Fatal("the first challenge is the browser's to solve")
	}
	if g.BannerJS("www.ziprecruiter.com") != "" {
		t.Error("one challenge is not trouble yet")
	}
	// The page's own API call is challenged too: counts toward the loop.
	xhr, _ := http.NewRequest("GET", "https://api.ziprecruiter.com/location", nil)
	xhr.Header.Set("Sec-Fetch-Dest", "empty")
	now = now.Add(5 * time.Second)
	if g.Inspect(xhr, challenge(xhr)) {
		t.Fatal("an XHR is never replaced")
	}
	js := g.BannerJS("www.ziprecruiter.com")
	if !strings.Contains(js, "ziprecruiter.com") || !strings.Contains(js, g.token) || !strings.Contains(js, Path) {
		t.Errorf("banner should now be offered for the site: %q", js)
	}
	if g.BannerJS("www.lowes.com") != "" {
		t.Error("other sites are not affected")
	}

	now = now.Add(5 * time.Second)
	resp := challenge(req)
	if !g.Inspect(req, resp) {
		t.Fatal("a repeated challenge document is the loop; replace it")
	}
	body := readBody(t, resp)
	if !strings.Contains(body, "Cloudflare") || !strings.Contains(body, "Just a moment...") || !strings.Contains(body, "Verifying you are human.") {
		t.Errorf("interstitial should quote Cloudflare's page: %s", body)
	}

	// After the window the slate is clean.
	now = now.Add(challengeWindow + time.Second)
	if g.Inspect(req, challenge(req)) {
		t.Error("an isolated challenge after the window is the browser's again")
	}
}

func TestHandleExcludesHostAndRedirects(t *testing.T) {
	fb := &fakeBypass{}
	g := New(Options{Bypass: fb})
	form := url.Values{"token": {g.token}, "back": {"https://www.lowes.com/pl/Tools?x=1"}}
	req, _ := http.NewRequest("POST", "https://www.lowes.com"+Path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := g.Handle(req)
	if resp == nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("want 303, got %+v", resp)
	}
	if got := resp.Header.Get("Location"); got != "https://www.lowes.com/pl/Tools?x=1" {
		t.Errorf("Location = %q", got)
	}
	if !resp.Close {
		t.Error("redirect must close the connection so the browser reconnects (and is tunneled)")
	}
	if len(fb.added) != 1 || fb.added[0] != "*.lowes.com" {
		t.Errorf("added = %v, want [*.lowes.com]", fb.added)
	}
}

func TestHandleRejectsForgeries(t *testing.T) {
	fb := &fakeBypass{}
	g := New(Options{Bypass: fb})

	post := func(token, back string) *http.Response {
		form := url.Values{"token": {token}, "back": {back}}
		req, _ := http.NewRequest("POST", "https://www.lowes.com"+Path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return g.Handle(req)
	}
	if resp := post("wrong", "https://www.lowes.com/"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("bad token: status %d", resp.StatusCode)
	}
	if resp := post("", "https://www.lowes.com/"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no token: status %d", resp.StatusCode)
	}
	if len(fb.added) != 0 {
		t.Fatalf("nothing may be added without the token: %v", fb.added)
	}
	// A "back" on another host is replaced by the site root.
	if resp := post(g.token, "https://evil.example/phish"); resp.Header.Get("Location") != "/" {
		t.Errorf("open redirect: Location = %q", resp.Header.Get("Location"))
	}
	if resp := post(g.token, "javascript:alert(1)"); resp.Header.Get("Location") != "/" {
		t.Errorf("javascript: Location = %q", resp.Header.Get("Location"))
	}

	get, _ := http.NewRequest("GET", "https://www.lowes.com"+Path, nil)
	if resp := g.Handle(get); resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Error("GET on the reserved path must be answered locally, never forwarded")
	}
	other, _ := http.NewRequest("GET", "https://www.lowes.com/other", nil)
	if g.Handle(other) != nil {
		t.Error("ordinary paths are not ours")
	}
}

func TestPatternFor(t *testing.T) {
	cases := map[string]string{
		"www.lowes.com":          "*.lowes.com",
		"lowes.com":              "*.lowes.com",
		"api.ziprecruiter.co.uk": "*.ziprecruiter.co.uk",
		"192.168.1.10":           "192.168.1.10",
		"intranet":               "intranet",
	}
	for host, want := range cases {
		if got := patternFor(host); got != want {
			t.Errorf("patternFor(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestQuoteOfStripsMarkupAndCaps(t *testing.T) {
	long := strings.Repeat("word ", 200)
	title, text := quoteOf([]byte("<html><head><title> Denied &amp; gone </title><style>b{}</style><script>x=1</script></head><body><h1>Oops</h1><p>" + long + "</p></body></html>"))
	if title != "Denied & gone" {
		t.Errorf("title = %q", title)
	}
	if !strings.HasPrefix(text, "Oops word word") || strings.Contains(text, "x=1") || strings.Contains(text, "b{}") {
		t.Errorf("text = %q", text)
	}
	if len([]rune(text)) > maxQuote+1 || !strings.HasSuffix(text, "…") {
		t.Errorf("text not capped: %d chars", len(text))
	}
}

func TestInterstitialEscapesSiteText(t *testing.T) {
	g := New(Options{})
	req := docRequest(t, "https://www.lowes.com/")
	body := `<html><head><title>Access Denied</title></head><body>Access Denied <img src=x onerror=alert(1)> &lt;b&gt;x&lt;/b&gt;</body></html>`
	resp := response(req, 403, body, "Server", "AkamaiGHost", "Content-Type", "text/html")
	if !g.Inspect(req, resp) {
		t.Fatal("should be replaced")
	}
	out := readBody(t, resp)
	if strings.Contains(out, "<img") || strings.Contains(out, "<b>x</b>") {
		t.Errorf("site text must be escaped: %s", out)
	}
	if !strings.Contains(out, "&lt;b&gt;x&lt;/b&gt;") {
		t.Error("decoded entities must be re-escaped for display")
	}
}

func TestReconnect(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://www.lowes.com/cart?x=1", strings.NewReader("a=b"))
	resp := Reconnect(req)
	if resp.StatusCode != http.StatusTemporaryRedirect || resp.Header.Get("Location") != "https://www.lowes.com/cart?x=1" {
		t.Errorf("got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !resp.Close || resp.Header.Get("Connection") != "close" {
		t.Error("must retire the intercepted connection")
	}
}
