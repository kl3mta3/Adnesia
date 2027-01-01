// Command fakerelease is a tiny stand-in for the GitHub Releases API, for
// testing the self-updater without touching the internet. It serves one
// release whose adnesia.exe asset is the given file, with the SHA-256 digest
// GitHub would publish.
//
//	go run ./tools/fakerelease -addr 127.0.0.1:18090 -tag v1.0.0 -exe path\to\adnesia.exe
//
// Then run Adnesia with ADNESIA_UPDATE_API=http://127.0.0.1:18090.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18090", "listen address")
	tag := flag.String("tag", "v1.0.0", "release tag to advertise")
	exe := flag.String("exe", "", "file to serve as the adnesia.exe asset")
	flag.Parse()
	if *exe == "" {
		log.Fatal("-exe is required")
	}
	data, err := os.ReadFile(*exe)
	if err != nil {
		log.Fatal(err)
	}
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/", func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": *tag,
			"html_url": base + "/release-page",
			"assets": []map[string]any{{
				"name":                 "adnesia.exe",
				"browser_download_url": base + "/download/adnesia.exe",
				"size":                 len(data),
				"digest":               digest,
			}},
		})
		log.Printf("served release %s to %s", *tag, r.RemoteAddr)
	})
	mux.HandleFunc("/download/adnesia.exe", func(w http.ResponseWriter, r *http.Request) {
		// Redirect first, like GitHub does (release assets live on a CDN).
		http.Redirect(w, r, "/cdn/adnesia.exe", http.StatusFound)
	})
	mux.HandleFunc("/cdn/adnesia.exe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		_, _ = w.Write(data)
		log.Printf("served asset (%d bytes) to %s", len(data), r.RemoteAddr)
	})
	log.Printf("fake GitHub on http://%s serving %s as %s (%d bytes, %s)", *addr, *exe, *tag, len(data), digest)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
