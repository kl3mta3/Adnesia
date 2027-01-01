//go:build !linux

// adnesia-android is built for Android (GOOS=android, which carries the linux
// build tag). On any other system it only explains itself, so that go vet and
// go test over ./... keep working on the Windows development machine.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "adnesia-android is the core of the Android app; build it with GOOS=android (see build-android.ps1)")
	os.Exit(2)
}
