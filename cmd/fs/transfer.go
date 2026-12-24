package main

import (
	"fmt"
	"os"

	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/vault"
)

// copyVerified reads a vault from src, checks its structure and audit chain,
// and stores the exact bytes it read in dst. dst is only written if the vault
// verifies and check (if any) accepts it, and an existing vault in dst is never replaced.
func copyVerified(src, dst storage.Storage, check func(*vault.Vault) error) (*vault.Vault, *vault.Report, error) {
	data, err := src.Read()
	if err != nil {
		return nil, nil, err
	}
	v, err := vault.Parse(data)
	if err != nil {
		return nil, nil, err
	}
	rep, err := v.Verify(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("refusing to copy a vault that fails verification: %w", err)
	}
	if check != nil {
		if err := check(v); err != nil {
			return nil, nil, err
		}
	}
	if err := dst.Create(data); err != nil {
		return nil, nil, err
	}
	return v, rep, nil
}

func printCopy(e env, verb, to string, v *vault.Vault, rep *vault.Report) {
	fmt.Fprintf(e.Stdout, "%s vault %s to %s: %d of %d contacts, share set %d, %d signed events.\n",
		verb, shortID(v.VaultID), to, rep.Threshold, rep.Total, rep.ShareSet, rep.Length)
	fmt.Fprintln(e.Stdout, "The copy is byte-identical. It is as secret as the original: protect it the same way.")
}

func runExport(e env, args []string) error {
	fs := newFlags(e, "export")
	vaultPath := fs.String("vault", os.Getenv("FOREVERSAFE_VAULT"), "vault file (default $FOREVERSAFE_VAULT)")
	out := fs.String("o", "", "file to create (required)")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *vaultPath == "" || *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(e.Stderr, "export needs -vault VAULT and -o FILE")
		return errUsage
	}
	v, rep, err := copyVerified(storage.File{Path: *vaultPath}, storage.File{Path: *out}, func(v *vault.Vault) error { return e.track(*vaultPath, v, *accept) })
	if err != nil {
		return err
	}
	printCopy(e, "Exported", *out, v, rep)
	return nil
}

func runImport(e env, args []string) error {
	fs := newFlags(e, "import")
	out := fs.String("o", "", "vault file to create (required)")
	accept := acceptFlag(fs)
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if *out == "" || fs.NArg() != 1 {
		fmt.Fprintln(e.Stderr, "import needs -o VAULT and the FILE to import")
		return errUsage
	}
	v, rep, err := copyVerified(storage.File{Path: fs.Arg(0)}, storage.File{Path: *out}, func(v *vault.Vault) error { return e.track(fs.Arg(0), v, *accept) })
	if err != nil {
		return err
	}
	printCopy(e, "Imported", *out, v, rep)
	fmt.Fprintln(e.Stdout, "Use the owner key file that belongs to this vault with -key; nothing else is needed.")
	return nil
}
