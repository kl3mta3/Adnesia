//go:build linux

// Command adnesia-android is Adnesia's core for the Android app.
//
// It is an ordinary Go program, built with CGO disabled and shipped inside the
// APK as a native library (lib/<abi>/libadnesia.so) so the app may execute it.
// The Kotlin side owns what only an app can own, the VpnService, the
// notification and the certificate install, and talks to this process over a
// Unix socket (see control.go). Everything else is the same code as the
// Windows build: the filter engine, the MITM proxy with cosmetic and YouTube
// injection, the bot-block interstitial, the passthrough list and the
// dashboard, which the app shows in a WebView.
//
// Two things are Android-specific. DNS queries from every app arrive through
// the VPN tunnel and are answered by package dnsfilter, which blocks ad and
// tracker domains device-wide without touching the apps' traffic. And the
// proxy, which Android hands to apps as the VPN network's HTTP proxy, only
// intercepts HTTPS for clients that trust the user-installed CA: browsers and
// this app's own YouTube player. Everything else is tunneled untouched, except
// that a tunnel to a host the lists block outright is refused.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"adnesia/internal/botblock"
	"adnesia/internal/bypass"
	"adnesia/internal/ca"
	"adnesia/internal/config"
	"adnesia/internal/cosmetic"
	"adnesia/internal/dnsfilter"
	"adnesia/internal/filter"
	"adnesia/internal/lists"
	"adnesia/internal/proxy"
	"adnesia/internal/stats"
	"adnesia/internal/web"
)

var (
	build   = "dev"
	version = "0.0.0-dev"
)

// browserPackages are the Android apps known to trust user-installed CAs, so
// their HTTPS can be intercepted and cleaned like on Windows. Any other app
// is tunneled untouched.
var browserPackages = map[string]bool{
	"com.android.chrome":                true,
	"com.chrome.beta":                   true,
	"com.chrome.dev":                    true,
	"com.chrome.canary":                 true,
	"org.chromium.chrome":               true,
	"com.microsoft.emmx":                true, // Edge
	"com.microsoft.emmx.beta":           true,
	"com.microsoft.emmx.dev":            true,
	"com.microsoft.emmx.canary":         true,
	"org.mozilla.firefox":               true,
	"org.mozilla.firefox_beta":          true,
	"org.mozilla.fenix":                 true,
	"org.mozilla.focus":                 true,
	"com.brave.browser":                 true,
	"com.brave.browser_beta":            true,
	"com.brave.browser_nightly":         true,
	"com.sec.android.app.sbrowser":      true, // Samsung Internet
	"com.sec.android.app.sbrowser.beta": true,
	"com.opera.browser":                 true,
	"com.opera.browser.beta":            true,
	"com.opera.mini.native":             true,
	"com.vivaldi.browser":               true,
	"com.duckduckgo.mobile.android":     true,
	"com.kiwibrowser.browser":           true,
	"app.vanadium.browser":              true,
	"com.mi.globalbrowser":              true,
	"com.heytap.browser":                true,
}

func main() {
	var (
		dataDir   = flag.String("data", "", "data directory (the app's private files dir)")
		proxyAddr = flag.String("proxy", "127.0.0.1:8181", "proxy address handed to the VPN network")
		player    = flag.String("player", "127.0.0.1:8183", "proxy address for the app's own YouTube player (always intercepts)")
		dashboard = flag.String("dashboard", "127.0.0.1:8182", "dashboard address shown in the app")
		control   = flag.String("control", "", "Unix socket path the app connects to (default <data>/control.sock)")
		verbose   = flag.Bool("v", false, "debug logging")
	)
	flag.Parse()
	if *dataDir == "" {
		fmt.Fprintln(os.Stderr, "adnesia-android: -data is required")
		os.Exit(2)
	}
	if *control == "" {
		*control = filepath.Join(*dataDir, "control.sock")
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(logWriter(*dataDir), &slog.HandlerOptions{Level: level}))

	c := &core{log: log, proxyAddr: *proxyAddr, playerAddr: *player, dashAddr: *dashboard}
	if err := c.run(*dataDir, *control); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// logWriter logs to stderr (logcat, via the app) and to adnesia.log in the
// data dir, truncated when it grows past a few MB.
func logWriter(dir string) io.Writer {
	_ = os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, "adnesia.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > 5<<20 {
		_ = os.Remove(path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return os.Stderr
	}
	return io.MultiWriter(os.Stderr, f)
}

// core holds the running components; it is the dashboard's Controller.
type core struct {
	log                             *slog.Logger
	proxyAddr, playerAddr, dashAddr string
	playerPort                      string

	cfg       *config.Config
	bypass    *bypass.Manager
	authority *ca.CA
	engine    *filter.Engine
	cos       *cosmetic.Engine
	stats     *stats.Stats
	guard     *botblock.Guard
	proxy     *proxy.Proxy
	web       *web.Server
	dns       *dnsfilter.Filter
	ctl       *controlServer

	caTrusted atomic.Bool
	upstreams atomic.Pointer[[]string]
	ownPkg    atomic.Pointer[string]

	cfgMu sync.Mutex
}

func (c *core) run(dataDir, controlPath string) error {
	cfg, err := config.LoadDir(dataDir)
	if err != nil {
		return err
	}
	cfg.ProxyAddr, cfg.DashboardAddr = c.proxyAddr, c.dashAddr
	c.cfg = cfg
	if _, port, err := net.SplitHostPort(c.playerAddr); err == nil {
		c.playerPort = port
	}
	installResolver(c.upstreamList)

	c.bypass, err = bypass.NewManager(dataDir, cfg.BypassDomains, c.log)
	if err != nil {
		return err
	}
	c.authority, err = ca.EnsureCA(dataDir)
	if err != nil {
		return err
	}
	c.log.Info("core starting", "version", version, "build", build, "data", dataDir, "cert", c.authority.CertPath())

	// The control socket comes up first so the app can connect (and hand over
	// the tunnel) while the filter lists are still loading.
	c.ctl = newControlServer(c, c.log)
	if err := c.ctl.listen(controlPath); err != nil {
		return err
	}
	defer c.ctl.close()

	lm, err := lists.New(dataDir, cfg.Lists, 24*time.Hour, c.log)
	if err != nil {
		return err
	}
	c.engine, c.cos, err = lm.Build(context.Background())
	if err != nil {
		return err
	}
	c.stats = stats.New(500)
	c.guard = botblock.New(botblock.Options{Bypass: c.bypass, Log: c.log})
	c.dns = dnsfilter.New(dnsfilter.Options{
		Engine:   c.engine,
		Enabled:  c.Enabled,
		Stats:    c.stats,
		Upstream: c.upstreamList,
		Log:      c.log,
	})

	c.proxy, err = proxy.New(proxy.Options{
		Addr:          c.proxyAddr,
		ExtraAddrs:    []string{c.playerAddr},
		CACert:        c.authority.TLS,
		Bypass:        c.bypass,
		Engine:        c.engine,
		Cosmetic:      c.cos,
		Stats:         c.stats,
		InjectGeneric: cfg.CosmeticGeneric,
		BotBlock:      c.guard,
		Intercept:     c.intercept,
		Log:           c.log,
	})
	if err != nil {
		return err
	}
	c.proxy.SetEnabled(cfg.Enabled)
	c.applySettings()
	go func() {
		if err := c.proxy.Start(); err != nil && err != http.ErrServerClosed {
			c.log.Error("proxy stopped", "err", err)
		}
	}()

	c.web = web.New(web.Options{
		Addr:          c.dashAddr,
		Controller:    c,
		Stats:         c.stats,
		Bypass:        c.bypass,
		NetworkRules:  c.engine.Count(),
		CosmeticRules: c.cos.Count(),
		ProxyAddr:     c.proxyAddr,
		Build:         build,
		Version:       version,
		Platform:      "android",
		Log:           c.log,
	})
	go func() {
		if err := c.web.Start(); err != nil && err != http.ErrServerClosed {
			c.log.Error("dashboard stopped", "err", err)
		}
	}()
	c.ctl.ready()
	c.log.Info("core ready", "proxy", c.proxyAddr, "player", c.playerAddr, "dashboard", c.dashAddr, "rules", c.engine.Count(), "cosmetic", c.cos.Count())

	// Run until the app closes our stdin (it holds the pipe for our lifetime,
	// so its death ends ours) or the system asks us to stop.
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(done)
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-done:
		c.log.Info("stdin closed; stopping")
	case s := <-sig:
		c.log.Info("signal; stopping", "signal", s.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = c.web.Stop(ctx)
	_ = c.proxy.Stop(ctx)
	return nil
}

// intercept is the proxy's per-CONNECT policy: the player port always
// intercepts (the player trusts our CA itself); on the VPN proxy port only
// browsers and this app do, found by asking the app who owns the connection.
func (c *core) intercept(req *http.Request, host string) bool {
	if la, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if _, port, err := net.SplitHostPort(la.String()); err == nil && port == c.playerPort {
			return true
		}
	}
	if !c.caTrusted.Load() {
		return false // nothing on the device trusts our CA yet; intercepting would only break HTTPS
	}
	_, portStr, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return false
	}
	pkg, err := c.ctl.ownerOf(portStr)
	if err != nil {
		c.log.Debug("owner lookup failed; tunneling", "host", host, "err", err)
		return false
	}
	if own := c.ownPkg.Load(); own != nil && pkg == *own {
		return true
	}
	return browserPackages[pkg]
}

func (c *core) upstreamList() []string {
	if p := c.upstreams.Load(); p != nil && len(*p) > 0 {
		return *p
	}
	return dnsfilter.DefaultUpstreams
}

// setUpstreams records the device's resolvers as "ip:53" entries.
func (c *core) setUpstreams(servers []string) {
	var out []string
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, net.JoinHostPort(s, "53"))
		} else if _, _, err := net.SplitHostPort(s); err == nil {
			out = append(out, s)
		}
	}
	c.upstreams.Store(&out)
	c.log.Info("upstream resolvers", "servers", out)
}

// installResolver makes Go's own lookups (list downloads, proxy dials) use
// the device's resolvers: Android has no /etc/resolv.conf, so the default
// resolver would try 127.0.0.1 and fail.
func installResolver(upstreams func() []string) {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, up := range upstreams() {
				d := net.Dialer{Timeout: 3 * time.Second}
				conn, err := d.DialContext(ctx, network, up)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

func (c *core) applySettings() {
	c.proxy.SetCategory(filter.CatAds, c.cfg.AdBlocking)
	c.proxy.SetCategory(filter.CatPrivacy, c.cfg.Privacy)
	c.proxy.SetCategory(filter.CatSecurity, c.cfg.WebProtection)
	c.proxy.SetCategory(filter.CatAnnoyances, c.cfg.Annoyances)
	c.proxy.SetGhost(c.cfg.GhostMode)
	c.proxy.SetInjectGeneric(c.cfg.CosmeticGeneric)
}

func (c *core) save() {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if err := c.cfg.Save(); err != nil {
		c.log.Warn("save config", "err", err)
	}
}

// Controller for the dashboard.

func (c *core) Enabled() bool { return c.proxy != nil && c.proxy.Enabled() }

func (c *core) SetEnabled(on bool) {
	if c.proxy == nil {
		return
	}
	c.proxy.SetEnabled(on)
	c.cfg.Enabled = on
	c.save()
}

func (c *core) Features() map[string]bool {
	if c.proxy == nil {
		return map[string]bool{}
	}
	return map[string]bool{
		"ad_blocking":         c.proxy.CategoryEnabled(filter.CatAds),
		"privacy_protection":  c.proxy.CategoryEnabled(filter.CatPrivacy),
		"web_protection":      c.proxy.CategoryEnabled(filter.CatSecurity),
		"annoyances_blocking": c.proxy.CategoryEnabled(filter.CatAnnoyances),
		"ghost_mode":          c.proxy.Ghost(),
		"cosmetic_generic":    c.proxy.InjectGeneric(),
	}
}

func (c *core) SetFeature(name string, on bool) bool {
	if c.proxy == nil {
		return false
	}
	switch name {
	case "ad_blocking":
		c.proxy.SetCategory(filter.CatAds, on)
		c.cfg.AdBlocking = on
	case "privacy_protection":
		c.proxy.SetCategory(filter.CatPrivacy, on)
		c.cfg.Privacy = on
	case "web_protection":
		c.proxy.SetCategory(filter.CatSecurity, on)
		c.cfg.WebProtection = on
	case "annoyances_blocking":
		c.proxy.SetCategory(filter.CatAnnoyances, on)
		c.cfg.Annoyances = on
	case "ghost_mode":
		c.proxy.SetGhost(on)
		c.cfg.GhostMode = on
	case "cosmetic_generic":
		c.proxy.SetInjectGeneric(on)
		c.cfg.CosmeticGeneric = on
	default:
		return false
	}
	c.save()
	c.log.Info("feature toggled", "name", name, "on", on)
	return true
}

func (c *core) TransparentStatus() string { return "" }

func (c *core) CATrusted() bool { return c.caTrusted.Load() }
