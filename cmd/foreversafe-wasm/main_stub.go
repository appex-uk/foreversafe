//go:build !(js && wasm)

// Command foreversafe-wasm is the browser client's Wasm module. Build it with
// GOOS=js GOARCH=wasm; this stub only keeps `go build ./...` working elsewhere.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "foreversafe-wasm must be built with GOOS=js GOARCH=wasm")
	os.Exit(2)
}
