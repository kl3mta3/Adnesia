// Package update checks GitHub Releases for a newer Adnesia version and, on
// request, installs it: the release's adnesia.exe is downloaded next to the
// running exe, verified against the SHA-256 GitHub publishes for the asset,
// swapped into place (the old exe is kept as adnesia.exe.old until the next
// start), and the app relaunches itself.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"adnesia/internal/dialer"
)

// AssetName is the release asset the updater installs.
const AssetName = "adnesia.exe"

// Status is the last known result, as shown on the dashboard.
type Status struct {
	Current     string    `json:"current"`                // running version, e.g. "0.9.0"
	Latest      string    `json:"latest,omitempty"`       // newest release tag seen, without "v"
	URL         string    `json:"url,omitempty"`          // release page
	Available   bool      `json:"available"`              // latest is newer than current
	Installable bool      `json:"installable"`            // the release has an adnesia.exe attached
	LastChecked time.Time `json:"last_checked,omitempty"` // zero until the first check
	Error       string    `json:"error,omitempty"`        // last check/install failed
	Checking    bool      `json:"checking"`
	Stage       string    `json:"stage,omitempty"`    // downloading, verifying, installing, restarting, failed
	Progress    int       `json:"progress,omitempty"` // percent, while downloading
}

type asset struct {
	url    string
	size   int64
	digest string // hex sha256, "" if GitHub gave none
}

// Checker polls one GitHub repository's latest release.
type Checker struct {
	current  string
	endpoint string // releases/latest API URL
	client   *http.Client
	log      *slog.Logger

	mu       sync.Mutex
	status   Status
	asset    asset
	applying bool
	stop     chan struct{}
	once     sync.Once
}

// New returns a checker for github.com/<owner>/<repo> comparing against the
// running version. apiBase is overridable for tests ("" = api.github.com).
func New(owner, repo, current, apiBase string, log *slog.Logger) *Checker {
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	if log == nil {
		log = slog.Default()
	}
	cur := strings.TrimPrefix(current, "v")
	return &Checker{
		current:  cur,
		endpoint: fmt.Sprintf("%s/repos/%s/%s/releases/latest", strings.TrimRight(apiBase, "/"), owner, repo),
		client: &http.Client{
			Timeout: 10 * time.Minute, // downloads; API calls get their own ctx timeout
			// Go straight out: never through our own proxy (loop), and from the
			// reserved port range so Kernel Mode leaves these packets alone.
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         dialer.DialContext,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
		log:    log,
		status: Status{Current: cur},
		stop:   make(chan struct{}),
	}
}

// Status returns the last result.
func (c *Checker) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

// Check queries GitHub now and returns the new status. A failed check keeps
// the last good result and records the error beside it.
func (c *Checker) Check(ctx context.Context) Status {
	c.mu.Lock()
	if c.status.Checking || c.applying {
		s := c.status
		c.mu.Unlock()
		return s
	}
	c.status.Checking = true
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	rel, err := c.fetchLatest(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.status.Checking = false
	c.status.LastChecked = time.Now()
	if err != nil {
		c.status.Error = err.Error()
		c.log.Warn("update check failed", "err", err)
		return c.status
	}
	c.status.Error = ""
	c.status.Stage = ""
	c.status.Latest = rel.version
	c.status.URL = rel.url
	c.status.Available = rel.version != "" && Newer(rel.version, c.current)
	c.asset = rel.asset
	c.status.Installable = c.status.Available && rel.asset.url != ""
	c.log.Info("update check", "current", c.current, "latest", rel.version, "available", c.status.Available, "installable", c.status.Installable)
	return c.status
}

// ErrNoRelease means GitHub answered 404: the repository is private (hidden
// from anonymous requests) or has no release yet.
var ErrNoRelease = errors.New("GitHub answered 404: the repo is private or has no release yet")

type release struct {
	version string
	url     string
	asset   asset
}

func (c *Checker) fetchLatest(ctx context.Context) (release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return release{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Adnesia/"+c.current)
	resp, err := c.client.Do(req)
	if err != nil {
		return release{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return release{}, ErrNoRelease
	case resp.StatusCode != http.StatusOK:
		return release{}, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Assets  []struct {
			Name   string `json:"name"`
			URL    string `json:"browser_download_url"`
			Size   int64  `json:"size"`
			Digest string `json:"digest"` // "sha256:<hex>" when GitHub computed it
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return release{}, fmt.Errorf("bad release JSON: %w", err)
	}
	if rel.TagName == "" {
		return release{}, ErrNoRelease
	}
	out := release{version: strings.TrimPrefix(rel.TagName, "v"), url: rel.HTMLURL}
	for _, a := range rel.Assets {
		if strings.EqualFold(a.Name, AssetName) {
			out.asset = asset{url: a.URL, size: a.Size, digest: strings.ToLower(strings.TrimPrefix(a.Digest, "sha256:"))}
			break
		}
	}
	return out, nil
}

// Apply downloads the latest release's exe, verifies it, swaps it in for
// exePath and then calls relaunch (which should start the new exe and exit
// this process). Check must have found an installable release first.
func (c *Checker) Apply(ctx context.Context, exePath string, relaunch func() error) error {
	c.mu.Lock()
	if c.applying || c.status.Checking {
		c.mu.Unlock()
		return errors.New("an update is already in progress")
	}
	if !c.status.Installable || c.asset.url == "" {
		c.mu.Unlock()
		return errors.New("no installable release: run a check first, and the release must have adnesia.exe attached")
	}
	c.applying = true
	a := c.asset
	ver := c.status.Latest
	c.status.Error = ""
	c.mu.Unlock()

	err := c.apply(ctx, exePath, a, ver, relaunch)

	c.mu.Lock()
	c.applying = false
	if err != nil {
		c.status.Stage = "failed"
		c.status.Progress = 0
		c.status.Error = err.Error()
		c.log.Warn("update failed", "version", ver, "err", err)
	}
	c.mu.Unlock()
	return err
}

func (c *Checker) setStage(stage string, progress int) {
	c.mu.Lock()
	c.status.Stage = stage
	c.status.Progress = progress
	c.mu.Unlock()
}

func (c *Checker) apply(ctx context.Context, exePath string, a asset, ver string, relaunch func() error) error {
	newPath := exePath + ".new"
	oldPath := exePath + ".old"
	defer os.Remove(newPath) // gone after a successful rename; cleans up failures

	// 1) Download beside the exe (same volume, so the final rename is atomic).
	c.setStage("downloading", 0)
	c.log.Info("downloading update", "version", ver, "url", a.url)
	sum, n, err := c.download(ctx, a, newPath)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}

	// 2) Verify: size, GitHub's SHA-256 for the asset, and that it is a Windows exe.
	c.setStage("verifying", 100)
	if a.size > 0 && n != a.size {
		return fmt.Errorf("download incomplete: got %d bytes, release says %d", n, a.size)
	}
	if a.digest != "" && sum != a.digest {
		return fmt.Errorf("SHA-256 mismatch: downloaded %s, GitHub published %s", sum, a.digest)
	}
	if a.digest == "" {
		c.log.Warn("GitHub published no SHA-256 for the asset; relying on TLS only")
	}
	if err := checkPE(newPath); err != nil {
		return err
	}

	// 3) Swap: a running exe can't be overwritten on Windows but it can be
	// renamed, so move it aside and put the new one in its place.
	c.setStage("installing", 100)
	_ = os.Remove(oldPath)
	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("can't move the current exe aside (is its folder writable?): %w", err)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		_ = os.Rename(oldPath, exePath) // roll back
		return fmt.Errorf("can't put the new exe in place: %w", err)
	}
	c.log.Info("update installed", "version", ver, "path", exePath)

	// 4) Relaunch into the new exe.
	c.setStage("restarting", 100)
	if relaunch != nil {
		if err := relaunch(); err != nil {
			return fmt.Errorf("installed v%s but relaunch failed (start Adnesia again by hand): %w", ver, err)
		}
	}
	return nil
}

// download fetches a.url into path, returning the hex SHA-256 and byte count.
func (c *Checker) download(ctx context.Context, a asset, path string) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "Adnesia/"+c.current)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	total := a.size
	if total <= 0 {
		total = resp.ContentLength
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	var n int64
	buf := make([]byte, 256*1024)
	for {
		m, rerr := resp.Body.Read(buf)
		if m > 0 {
			if _, werr := f.Write(buf[:m]); werr != nil {
				f.Close()
				return "", 0, werr
			}
			h.Write(buf[:m])
			n += int64(m)
			if total > 0 {
				c.setStage("downloading", int(n*100/total))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			f.Close()
			return "", 0, rerr
		}
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// checkPE rejects anything that isn't a Windows executable (e.g. an HTML
// error page saved as the asset).
func checkPE(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil || hdr != [2]byte{'M', 'Z'} {
		return fmt.Errorf("%s is not a Windows executable", filepath.Base(path))
	}
	return nil
}

// CleanupOld removes the previous exe left beside exePath by an update. Call
// it at startup; it is harmless when there is none.
func CleanupOld(exePath string) {
	_ = os.Remove(exePath + ".old")
}

// Run checks shortly after start and then every interval until Stop.
func (c *Checker) Run(interval time.Duration) {
	first := time.NewTimer(30 * time.Second)
	defer first.Stop()
	select {
	case <-first.C:
		c.Check(context.Background())
	case <-c.stop:
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			c.Check(context.Background())
		case <-c.stop:
			return
		}
	}
}

// Stop ends Run.
func (c *Checker) Stop() { c.once.Do(func() { close(c.stop) }) }

// Newer reports whether version a is newer than b. Versions are dotted
// numbers with an optional leading "v" and an optional "-suffix" (a suffix
// such as -rc1 ranks below the bare version). Non-numeric parts compare as 0.
func Newer(a, b string) bool {
	return compare(a, b) > 0
}

func compare(a, b string) int {
	aNums, aSuf := split(a)
	bNums, bSuf := split(b)
	for i := 0; i < len(aNums) || i < len(bNums); i++ {
		var x, y int
		if i < len(aNums) {
			x = aNums[i]
		}
		if i < len(bNums) {
			y = bNums[i]
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	switch {
	case aSuf == bSuf:
		return 0
	case aSuf == "": // 1.0.0 > 1.0.0-rc1
		return 1
	case bSuf == "":
		return -1
	}
	return strings.Compare(aSuf, bSuf)
}

func split(v string) ([]int, string) {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	suffix := ""
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		suffix = v[i+1:]
		v = v[:i]
	}
	var nums []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		nums = append(nums, n)
	}
	return nums, suffix
}
