// Command fs (ForeverSafe) manages post-quantum, client-side-encrypted
// vaults whose recovery is split among trusted contacts.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/appexuk/foreversafe/internal/heads"
	"golang.org/x/term"
)

func main() {
	e := env{Stdout: os.Stdout, Stderr: os.Stderr, Now: time.Now, Passphrase: promptPassphrase, Value: promptValue, Confirm: promptConfirm}
	if path, err := heads.DefaultPath(); err == nil {
		e.Heads = &heads.Store{Path: path}
	} else {
		fmt.Fprintln(os.Stderr, "warning: rollback protection is off: no place to remember vault history. Set FOREVERSAFE_STATE to a file path.")
	}
	if err := run(e, os.Args[1:]); err != nil {
		if !errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		os.Exit(1)
	}
}

var stdin = bufio.NewReader(os.Stdin)

// promptPassphrase reads without echo from a terminal, or one line from
// piped standard input for scripts.
func promptPassphrase(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	fmt.Fprint(os.Stderr, prompt+": ")
	if term.IsTerminal(fd) {
		pw, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return pw, err
	}
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return nil, err
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

// promptValue reads a secret value without echo from a terminal, or all of
// piped standard input so notes and documents can contain newlines.
func promptValue(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt+": ")
		v, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return v, err
	}
	return io.ReadAll(io.LimitReader(stdin, 32<<20))
}

// promptConfirm asks a yes/no question; only the full word "yes" counts.
func promptConfirm(prompt string) (bool, error) {
	fmt.Fprint(os.Stderr, prompt+" Type yes to confirm: ")
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(line), "yes"), nil
}
