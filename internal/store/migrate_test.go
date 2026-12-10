package store

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadMigrations(t *testing.T) {
	tests := []struct {
		name    string
		files   []string
		want    []string
		wantErr string
	}{
		{name: "ordered", files: []string{"0002_b.sql", "0001_a.sql"}, want: []string{"a", "b"}},
		{name: "gap", files: []string{"0001_a.sql", "0003_c.sql"}, wantErr: "contiguous"},
		{name: "duplicate", files: []string{"0001_a.sql", "0001_b.sql"}, wantErr: "contiguous"},
		{name: "does not start at one", files: []string{"0002_a.sql"}, wantErr: "contiguous"},
		{name: "no number", files: []string{"init.sql"}, wantErr: "must look like"},
		{name: "short number", files: []string{"1_init.sql"}, wantErr: "must look like"},
		{name: "no description", files: []string{"0001_.sql"}, wantErr: "must look like"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := fstest.MapFS{}
			for _, f := range tt.files {
				fsys["migrations/"+f] = &fstest.MapFile{Data: []byte("SELECT 1;")}
			}
			got, err := loadMigrations(fsys)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d migrations, want %d", len(got), len(tt.want))
			}
			for i, m := range got {
				if m.name != tt.want[i] || m.version != i+1 {
					t.Errorf("migration %d = %04d_%s, want %04d_%s", i, m.version, m.name, i+1, tt.want[i])
				}
			}
		})
	}
}

func TestEmbeddedMigrationsAreValid(t *testing.T) {
	migrations, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if len(migrations) == 0 {
		t.Fatal("no embedded migration found")
	}
}
