// Command checkurl answers "would Adnesia block this URL?" using the cached
// filter lists, without running the proxy. Handy for diagnosing a broken site.
//
//	go run ./tools/checkurl <lists-dir> <url> [type] [document-domain]
//
// type is an ABP resource type ("xmlhttprequest", "script", "image", ...);
// document-domain is the site the request was made from (e.g. youtube.com).
package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"adnesia/internal/filter"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: checkurl <lists-dir> <url> [type] [document-domain]")
		os.Exit(2)
	}
	dir, target := os.Args[1], os.Args[2]
	typ, doc := "", ""
	if len(os.Args) > 3 {
		typ = os.Args[3]
	}
	if len(os.Args) > 4 {
		doc = os.Args[4]
	}

	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "no cached lists in", dir)
		os.Exit(1)
	}
	engine := filter.NewEngine()
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		engine.AddListCat(data, filter.CatAds)
	}

	u, err := url.Parse(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad url:", err)
		os.Exit(1)
	}
	req := filter.NewRequest(target, u.Hostname(), doc, typ)
	blocked, _ := engine.Match(req)
	fmt.Printf("%d rules loaded\n%-8s %s\n", engine.Count(), map[bool]string{true: "BLOCKED", false: "allowed"}[blocked], target)
	if block, exc := engine.Explain(req); block != "" {
		fmt.Printf("  matched rule:   %s\n", block)
		if exc != "" {
			fmt.Printf("  overridden by:  %s\n", exc)
		}
	}
}
