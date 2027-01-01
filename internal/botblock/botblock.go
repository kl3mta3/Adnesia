// Package botblock recognises when a site's bot protection has rejected
// Adnesia's connection, and answers with Adnesia's own page instead of the
// site's bare denial.
//
// When Adnesia intercepts a site, the connection the site sees is the one
// Adnesia opens, with Go's TLS handshake, not the browser's. Some bot
// protection (Akamai Bot Manager, Cloudflare's challenges) fingerprints that
// handshake, sees a User-Agent that says Chrome and a handshake that does not,
// and refuses: Akamai answers "Access Denied" with an errors.edgesuite.net
// reference, Cloudflare keeps re-issuing its challenge. No filter rule is
// involved, so nothing shows up in the blocked log and the user is left
// guessing. AdBlocker Ultimate, AdGuard and the rest handle this the same way:
// the site goes on an exclusion list and is no longer intercepted.
//
// Guard does that from inside the page. Inspect replaces a recognised denial
// with an interstitial that quotes the site's own message, explains what
// happened and offers one button: stop filtering this site and reload. The
// button posts back to the same host, on a path Adnesia reserves, where Handle
// adds the site to the passthrough list and sends the browser back to the page
// over a fresh, untouched connection.
package botblock

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"html"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"adnesia/internal/filter"
	"adnesia/internal/rewrite"
)

// Path is the URL path, on any intercepted host, that the interstitial's
// button posts to. Requests for it never reach the real server.
const Path = "/__adnesia__/exclude"

// Bypasser adds a pattern to the passthrough list (bypass.Manager does).
type Bypasser interface {
	Add(pattern string) error
}

// Options configures a Guard.
type Options struct {
	Bypass Bypasser
	Log    *slog.Logger
	Now    func() time.Time // defaults to time.Now; tests set it
}

// Guard recognises bot-protection denials and serves the interstitial.
// Share one Guard between every interception path so that the Cloudflare
// challenge counts, and the button's token, are the same everywhere.
type Guard struct {
	opts  Options
	token string // per-process secret the button must send back

	mu        sync.Mutex
	challenge map[string][]time.Time // registered domain -> recent Cloudflare challenges
}

const (
	// challengeWindow and challengeLimit define a looping Cloudflare
	// challenge: a browser normally passes one, so a second within the
	// window means the connection itself is being refused.
	challengeWindow = 2 * time.Minute
	challengeLimit  = 2
	maxTracked      = 1024
	maxQuote        = 400 // characters of the site's own message shown
)

// New builds a Guard.
func New(opts Options) *Guard {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return &Guard{opts: opts, token: hex.EncodeToString(b[:]), challenge: make(map[string][]time.Time)}
}

// Handle answers requests for Path; it returns nil for everything else, which
// is the site's business. A POST carrying the token adds the request's host
// to the passthrough list and redirects the browser back to the page with
// Connection: close, so the next connection is opened afresh and tunneled.
func (g *Guard) Handle(req *http.Request) *http.Response {
	if req.URL == nil || req.URL.Path != Path {
		return nil
	}
	if req.Method != http.MethodPost {
		return textResponse(req, http.StatusMethodNotAllowed, "Adnesia: POST only")
	}
	if req.Body != nil {
		req.Body = http.MaxBytesReader(nil, req.Body, 16<<10)
	}
	if err := req.ParseForm(); err != nil {
		return textResponse(req, http.StatusBadRequest, "Adnesia: bad form")
	}
	if subtle.ConstantTimeCompare([]byte(req.PostForm.Get("token")), []byte(g.token)) != 1 {
		return textResponse(req, http.StatusForbidden, "Adnesia: this page has expired; reload the site and try again")
	}
	host := hostOf(req)
	pattern := patternFor(host)
	if g.opts.Bypass == nil {
		return textResponse(req, http.StatusInternalServerError, "Adnesia: no passthrough list to add to")
	}
	if err := g.opts.Bypass.Add(pattern); err != nil {
		g.opts.Log.Warn("exclude site failed", "pattern", pattern, "err", err)
		return textResponse(req, http.StatusInternalServerError, "Adnesia: could not save the passthrough list: "+err.Error())
	}
	g.opts.Log.Info("site excluded from filtering", "host", host, "pattern", pattern)
	resp := textResponse(req, http.StatusSeeOther, "")
	resp.Header.Set("Location", sameHostURL(req, req.PostForm.Get("back")))
	return resp
}

// Inspect looks at the real server's response to req. When it is a
// bot-protection denial of Adnesia's connection, the response is replaced in
// place by the interstitial and Inspect returns true. Other responses are
// left untouched (Cloudflare challenges are counted, so a loop is noticed).
func (g *Guard) Inspect(req *http.Request, resp *http.Response) bool {
	if req == nil || resp == nil || req.URL == nil {
		return false
	}
	host := hostOf(req)
	kind := ""
	switch {
	case isCloudflareChallenge(resp):
		if !g.noteChallenge(host) {
			return false // the browser normally passes the first one
		}
		kind = "Cloudflare"
	case isAkamaiDenial(resp):
		kind = "Akamai"
	default:
		return false
	}
	if !isDocument(req) {
		return false // only a top-level page can be replaced by ours
	}

	changed, err := rewrite.Transform(resp, func(body []byte) ([]byte, bool) {
		if kind == "Akamai" && !bytes.Contains(bytes.ToLower(body), []byte("access denied")) {
			return nil, false
		}
		title, quote := quoteOf(body)
		return g.render(kind, host, title, quote, req.URL.String()), true
	})
	if err != nil || !changed {
		return false
	}
	h := resp.Header
	for k := range h {
		switch strings.ToLower(k) {
		case "content-security-policy", "content-security-policy-report-only",
			"content-type", "cache-control", "etag", "last-modified", "expires":
			h.Del(k)
		}
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close") // the next connection must be a fresh one, so it can be tunneled
	resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
	resp.Close = true
	g.opts.Log.Info("bot protection rejected the connection", "kind", kind, "host", host, "url", req.URL.String())
	return true
}

// BannerJS returns a script that adds an Adnesia bar to the top of a page on
// host, offering the same button, when the host has been looping on Cloudflare
// challenges for its own API calls while the page itself still loads (the
// "Verifying…" spinner that never finishes). It returns "" otherwise.
func (g *Guard) BannerJS(host string) string {
	if !g.troubled(host) {
		return ""
	}
	var b strings.Builder
	_ = bannerTmpl.Execute(&b, map[string]string{
		"Site":  siteName(host),
		"Token": g.token,
		"Path":  Path,
	})
	return b.String()
}

// noteChallenge records a Cloudflare challenge for host and reports whether
// that makes it a loop.
func (g *Guard) noteChallenge(host string) bool {
	key := filter.RegisteredDomain(host)
	now := g.opts.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.challenge) >= maxTracked {
		g.challenge = make(map[string][]time.Time)
	}
	kept := g.challenge[key][:0]
	for _, t := range g.challenge[key] {
		if now.Sub(t) < challengeWindow {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	g.challenge[key] = kept
	return len(kept) >= challengeLimit
}

func (g *Guard) troubled(host string) bool {
	key := filter.RegisteredDomain(host)
	now := g.opts.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, t := range g.challenge[key] {
		if now.Sub(t) < challengeWindow {
			n++
		}
	}
	return n >= challengeLimit
}

func isCloudflareChallenge(resp *http.Response) bool {
	return strings.EqualFold(resp.Header.Get("Cf-Mitigated"), "challenge")
}

func isAkamaiDenial(resp *http.Response) bool {
	return resp.StatusCode == http.StatusForbidden &&
		strings.Contains(strings.ToLower(resp.Header.Get("Server")), "akamaighost") &&
		strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
}

// isDocument reports whether req loads a top-level page (not a script, image,
// frame or API call), which is the only thing our page can stand in for.
func isDocument(req *http.Request) bool {
	if dest := req.Header.Get("Sec-Fetch-Dest"); dest != "" {
		return dest == "document"
	}
	return strings.Contains(req.Header.Get("Accept"), "text/html")
}

func hostOf(req *http.Request) string {
	h := req.URL.Hostname()
	if h == "" {
		h = req.Host
		if hp, _, err := net.SplitHostPort(h); err == nil {
			h = hp
		}
	}
	return strings.ToLower(h)
}

// siteName is the registrable domain shown to the user: www.lowes.com → lowes.com.
func siteName(host string) string {
	if d := filter.RegisteredDomain(host); d != "" {
		return d
	}
	return host
}

// patternFor is the passthrough pattern that covers the site: "*.lowes.com"
// matches lowes.com and every subdomain. An IP literal or a bare name is used
// as is.
func patternFor(host string) string {
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return host
	}
	return "*." + siteName(host)
}

// sameHostURL returns raw if it is an absolute http(s) URL on the request's
// own host, else the site root, so the button can only send the browser back
// to the site it was on.
func sameHostURL(req *http.Request, raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Hostname(), hostOf(req)) {
		return "/"
	}
	return u.String()
}

var (
	reScriptStyle = regexp.MustCompile(`(?is)<(script|style|noscript)\b.*?</\s*(script|style|noscript)\s*>`)
	reTag         = regexp.MustCompile(`(?s)<[^>]*>`)
	reTitle       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reSpace       = regexp.MustCompile(`\s+`)
)

// quoteOf extracts the site's own message from its HTML: the title and the
// visible text, whitespace-collapsed and capped at maxQuote characters.
func quoteOf(body []byte) (title, text string) {
	if m := reTitle.FindSubmatch(body); m != nil {
		title = clean(string(m[1]))
	}
	stripped := reScriptStyle.ReplaceAll(body, nil)
	stripped = reTitle.ReplaceAll(stripped, nil)
	stripped = reTag.ReplaceAll(stripped, []byte(" "))
	text = clean(string(stripped))
	if len(text) > maxQuote {
		cut := strings.LastIndex(text[:maxQuote], " ")
		if cut < maxQuote/2 {
			cut = maxQuote
		}
		text = text[:cut] + "…"
	}
	return title, text
}

func clean(s string) string {
	return strings.TrimSpace(reSpace.ReplaceAllString(html.UnescapeString(s), " "))
}

func textResponse(req *http.Request, status int, body string) *http.Response {
	h := http.Header{}
	h.Set("Cache-Control", "no-store")
	h.Set("Connection", "close")
	if body != "" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	}
	return &http.Response{
		Status:        http.StatusText(status),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
		Close:         true,
	}
}

func (g *Guard) render(kind, host, title, quote, back string) []byte {
	var b bytes.Buffer
	_ = pageTmpl.Execute(&b, map[string]any{
		"Kind":    kind,
		"Host":    host,
		"Site":    siteName(host),
		"Pattern": patternFor(host),
		"Title":   title,
		"Quote":   quote,
		"Back":    back,
		"Token":   g.token,
		"Path":    Path,
		"Why":     why(kind),
	})
	return b.Bytes()
}

func why(kind string) string {
	switch kind {
	case "Cloudflare":
		return "Cloudflare keeps challenging this site. The challenge itself is answered, but Cloudflare then rejects the connection Adnesia opens on your behalf: its handshake does not look like your browser's, so it is treated as a bot."
	default:
		return "Akamai's bot protection rejected the connection Adnesia opens on your behalf: its handshake does not look like your browser's, so it is treated as a bot."
	}
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Adnesia: {{.Site}} rejected the connection</title>
<style>
  :root{--bg:#0e1013;--panel:#171a21;--panel2:#1e222b;--border:#2a2f3a;--text:#eef2f6;--muted:#8b94a3;--orange:#ff7a1a;--orange2:#ff9a4d;--off:#e5564e}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
  a{color:var(--orange2)}
  .wrap{max-width:680px;margin:0 auto;padding:48px 16px}
  .brand{font-size:22px;font-weight:800;letter-spacing:-.5px;margin-bottom:18px}
  .brand b{color:var(--orange)}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:24px;box-shadow:0 2px 10px rgba(0,0,0,.35)}
  h1{font-size:22px;margin:0 0 10px}
  h1 span{color:var(--off)}
  p{margin:0 0 14px;color:var(--muted)}
  blockquote{margin:0 0 18px;padding:12px 16px;background:var(--panel2);border-left:3px solid var(--off);border-radius:8px;color:var(--text);font-size:14px}
  blockquote .t{font-weight:700;display:block;margin-bottom:4px}
  .btn{font:inherit;font-weight:700;cursor:pointer;border:none;border-radius:12px;padding:14px 26px;font-size:16px;color:#1a1205;background:linear-gradient(180deg,var(--orange2),var(--orange));box-shadow:0 4px 16px rgba(255,122,26,.35)}
  .row{display:flex;align-items:center;gap:18px;flex-wrap:wrap;margin-top:8px}
  .small{font-size:12px;color:var(--muted);margin-top:18px}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand"><b>Ad</b>nesia</div>
  <div class="card">
    <h1><span>{{.Kind}}</span> rejected the connection to {{.Host}}</h1>
    <p>The site answered:</p>
    <blockquote>{{if .Title}}<span class="t">{{.Title}}</span>{{end}}{{.Quote}}</blockquote>
    <p>{{.Why}} No filter rule blocked anything here.</p>
    <p>You can stop filtering <b>{{.Site}}</b>. Adnesia will then connect your browser to it directly, with no ad blocking on that site, and reload the page. The site stays on the passthrough list in the dashboard, where you can remove it again.</p>
    <div class="row">
      <form method="post" action="{{.Path}}">
        <input type="hidden" name="token" value="{{.Token}}">
        <input type="hidden" name="back" value="{{.Back}}">
        <button class="btn" type="submit">Stop filtering {{.Site}} and reload</button>
      </form>
      <a href="{{.Back}}">Try again without changing anything</a>
    </div>
    <div class="small">Passthrough pattern that will be added: <code>{{.Pattern}}</code></div>
  </div>
</div>
</body>
</html>
`))

// bannerTmpl is injected into a page whose host is looping on Cloudflare
// challenges; it draws a bar across the top with the same button. Styles are
// set from script so a page's style-src policy cannot block them.
var bannerTmpl = template.Must(template.New("banner").Parse(`(function(){
if(window.top!==window||document.getElementById('adnesia-bar'))return;
function go(){
var bar=document.createElement('div');bar.id='adnesia-bar';
var s=bar.style;s.position='fixed';s.top='0';s.left='0';s.right='0';s.zIndex='2147483647';s.background='#171a21';s.color='#eef2f6';s.font='14px/1.4 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif';s.padding='10px 16px';s.display='flex';s.alignItems='center';s.gap='14px';s.flexWrap='wrap';s.boxShadow='0 2px 10px rgba(0,0,0,.45)';s.borderBottom='2px solid #ff7a1a';
var msg=document.createElement('span');msg.textContent={{.Site}}+': Cloudflare keeps rejecting the connections Adnesia opens to it, so parts of this site will not load. No filter rule is involved.';
var f=document.createElement('form');f.method='post';f.action={{.Path}};
var t=document.createElement('input');t.type='hidden';t.name='token';t.value={{.Token}};
var b=document.createElement('input');b.type='hidden';b.name='back';b.value=location.href;
var btn=document.createElement('button');btn.type='submit';btn.textContent='Stop filtering '+{{.Site}}+' and reload';
var bs=btn.style;bs.font='inherit';bs.fontWeight='700';bs.cursor='pointer';bs.border='none';bs.borderRadius='8px';bs.padding='8px 14px';bs.color='#1a1205';bs.background='#ff7a1a';
var x=document.createElement('button');x.type='button';x.textContent='Dismiss';x.onclick=function(){bar.remove()};
var xs=x.style;xs.font='inherit';xs.cursor='pointer';xs.border='1px solid #2a2f3a';xs.borderRadius='8px';xs.padding='8px 14px';xs.color='#eef2f6';xs.background='transparent';
f.appendChild(t);f.appendChild(b);f.appendChild(btn);
bar.appendChild(msg);bar.appendChild(f);bar.appendChild(x);
document.body.appendChild(bar);
}
if(document.body)go();else document.addEventListener('DOMContentLoaded',go);
})();`))

// Reconnect answers a request that arrived on a connection Adnesia is already
// intercepting for a host that has since been put on the passthrough list
// (the button was just pressed, but the browser still has other connections
// to the site open through us). The browser is told to repeat the request
// over a new connection, which will be tunneled untouched: a 307 to the same
// URL keeps the method and body, and Connection: close retires this one.
func Reconnect(req *http.Request) *http.Response {
	resp := textResponse(req, http.StatusTemporaryRedirect, "")
	resp.Header.Set("Location", req.URL.String())
	return resp
}
