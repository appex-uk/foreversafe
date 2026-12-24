// Package migrations embeds the hosted PostgreSQL schema migrations.
package migrations

import "embed"

// Migrations contains forward-only hosted database migrations.
//
//go:embed *.sql
var Migrations embed.FS
