package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"github.com/appexuk/foreversafe/internal/testfixture"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: smoke-root VAULT_ID_HEX")
		os.Exit(2)
	}
	raw, err := base64.RawURLEncoding.DecodeString(os.Args[1])
	if err != nil || len(raw) != 16 {
		fmt.Fprintln(os.Stderr, "vault ID must be 16 bytes encoded with base64url")
		os.Exit(2)
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	fmt.Print(testfixture.RootWithPolicy(fmt.Sprintf(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":%q,"smoke":true}`, id)))
}
