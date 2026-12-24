// Command foreversafe-pin writes the integrity pins of the web client into its index.html.
//
//	foreversafe-pin [-check] [dir]
//
// With -check it changes nothing and fails if the pins do not match the files. dir defaults to web.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/appexuk/foreversafe/internal/pin"
)

func main() {
	check := flag.Bool("check", false, "verify the pins instead of writing them")
	flag.Parse()
	dir := "web"
	if flag.NArg() > 0 {
		dir = flag.Arg(0)
	}
	var err error
	if *check {
		err = pin.Check(dir)
	} else {
		err = pin.Apply(dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "foreversafe-pin:", err)
		os.Exit(1)
	}
}
