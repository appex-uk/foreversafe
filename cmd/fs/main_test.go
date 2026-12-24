package main

import (
	"os"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

func TestMain(m *testing.M) {
	kdfParams = crypto.MinKDFParams // keep tests fast; production uses DefaultKDFParams
	os.Exit(m.Run())
}
