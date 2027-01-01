// Command wdcheck validates WinDivert filter strings using the official
// compiler from WinDivert.dll (no driver, no admin). Run from the repo root so
// the DLL beside adnesia.exe is found. With no args it checks the filter the
// redirect engine uses; otherwise each argument is a filter to check.
package main

import (
	"fmt"
	"os"

	"adnesia/internal/redirect"
	"adnesia/internal/windivert"
)

func main() {
	cands := os.Args[1:]
	if len(cands) == 0 {
		cands = []string{redirect.Filter(8082)}
	}
	bad := false
	for _, f := range cands {
		if err := windivert.CompileFilter(f, windivert.LayerNetwork); err != nil {
			fmt.Printf("FAIL %v\n     %s\n", err, f)
			bad = true
		} else {
			fmt.Printf("ok   %s\n", f)
		}
	}
	if bad {
		os.Exit(1)
	}
}
