// Command tlscheck shows what a fingerprinting server sees from Adnesia's
// outbound connections, which are Go's own TLS stack, not the browser's.
//
//	go run ./tools/tlscheck                       # Go's stack, direct
//	go run ./tools/tlscheck -proxy 127.0.0.1:18080 -ca path\to\ca.crt
//	                                              # through a running (sandbox) Adnesia instance
//
// It fetches https://tls.peet.ws/api/clean, which reports the JA3/JA4 TLS
// fingerprints and the HTTP/2 "akamai" fingerprint of the connection.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

const probeURL = "https://tls.peet.ws/api/clean"

func main() {
	proxy := flag.String("proxy", "", "host:port of an Adnesia proxy to go through (optional)")
	caFile := flag.String("ca", "", "PEM file of the proxy's CA, needed with -proxy")
	target := flag.String("url", probeURL, "URL to fetch; the default reports the connection fingerprint")
	flag.Parse()
	probe := *target

	if *proxy != "" {
		pool := x509.NewCertPool()
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read -ca:", err)
			os.Exit(2)
		}
		pool.AppendCertsFromPEM(pem)
		tr := &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: *proxy}),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		}
		show("through Adnesia at "+*proxy, tr, probe)
		return
	}
	show("plain Go http.Transport (h2)", &http.Transport{ForceAttemptHTTP2: true}, probe)
	show("plain Go http.Transport (http/1.1)", &http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}, probe)
}

func show(label string, rt http.RoundTripper, target string) {
	fmt.Printf("== %s ==\n", label)
	c := &http.Client{Transport: rt, Timeout: 30 * time.Second}
	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36")
	if target == probeURL {
		req.Header.Set("Accept", "application/json")
	} else {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	resp, err := c.Do(req)
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	fmt.Printf("status %d, server saw %s\n%s\n\n", resp.StatusCode, resp.Proto, b)
}
