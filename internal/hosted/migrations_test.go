package hosted

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/hosted/migrations"
)

func TestHostedMigrationIsEmbeddedAndForwardOnly(t *testing.T) {
	t.Parallel()
	entries, err := fs.Glob(migrations.Migrations, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(entries)
	if len(entries) != 4 ||
		entries[0] != "001_hosted_objects.up.sql" ||
		entries[1] != "002_hosted_relationship_audit.up.sql" ||
		entries[2] != "003_hosted_security_events.up.sql" ||
		entries[3] != "004_hosted_recovery.up.sql" {
		t.Fatalf("migration entries = %v", entries)
	}
	var sql strings.Builder
	for _, entry := range entries {
		data, err := fs.ReadFile(migrations.Migrations, entry)
		if err != nil {
			t.Fatal(err)
		}
		sql.Write(data)
	}
	for _, required := range []string{
		"CREATE TABLE IF NOT EXISTS hosted_vaults",
		"CREATE TABLE IF NOT EXISTS hosted_compartments",
		"CREATE TABLE IF NOT EXISTS hosted_objects",
		"CREATE TABLE IF NOT EXISTS hosted_object_versions",
		"CREATE TABLE IF NOT EXISTS hosted_relationships",
		"CREATE TABLE IF NOT EXISTS hosted_idempotency",
		"CREATE TABLE IF NOT EXISTS hosted_compartment_audit",
		"CREATE TABLE IF NOT EXISTS hosted_security_events",
		"ALTER TABLE hosted_service_state",
	} {
		if !strings.Contains(sql.String(), required) {
			t.Errorf("migration missing %q", required)
		}
	}
	if strings.Contains(sql.String(), ".down.sql") || strings.Contains(sql.String(), "DROP TABLE") {
		t.Fatal("forward-only migration contains rollback SQL")
	}
}
