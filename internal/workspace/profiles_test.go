package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/ahmmz/corsac/internal/config"
)

func TestLoadCollectionProfileFailsClosed(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	if err := ds.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs() error = %v", err)
	}

	if _, err := ds.LoadCollectionProfile("missing"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("LoadCollectionProfile(missing) error = %v, want not found", err)
	}

	for _, name := range []string{"../default", "/default", "custom/../../default", `custom\default`} {
		if _, err := ds.LoadCollectionProfile(name); err == nil || !strings.Contains(err.Error(), "invalid collection profile name") {
			t.Errorf("LoadCollectionProfile(%q) error = %v, want invalid name", name, err)
		}
	}

	malformed := filepath.Join(ds.GetProfilesDir(), "broken.yaml")
	if err := os.WriteFile(malformed, []byte("name: broken\nfiles:\n  - path: /tmp/x\n    typo: true\n"), 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if _, err := ds.LoadCollectionProfile("broken"); err == nil || !strings.Contains(err.Error(), "field typo not found") {
		t.Fatalf("LoadCollectionProfile(broken) error = %v, want strict parse error", err)
	}

	profile, err := ds.LoadCollectionProfile("default")
	if err != nil {
		t.Fatalf("LoadCollectionProfile(default) error = %v", err)
	}
	if profile.Name != "default" {
		t.Fatalf("LoadCollectionProfile(default) name = %q", profile.Name)
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	path := filepath.Join(ds.RootDir, "config.yaml")
	data := []byte("data_dir: /tmp/corsac\nconcurrency: 3\nunexpected: true\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	if _, err := ds.loadConfig(path); err == nil || !strings.Contains(err.Error(), "field unexpected not found") {
		t.Fatalf("loadConfig() error = %v, want unknown-field error", err)
	}
}

func TestLoadConfigAppliesDefaultsAndValidatesLimits(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}

	t.Run("partial config inherits safe defaults", func(t *testing.T) {
		path := filepath.Join(ds.RootDir, "partial.yaml")
		if err := os.WriteFile(path, []byte("data_dir: /tmp/corsac\n"), 0600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		config, err := ds.loadConfig(path)
		if err != nil {
			t.Fatalf("loadConfig() error = %v", err)
		}
		if config.Concurrency != 10 || config.Collection == nil || config.Collection.MaxConcurrent != 5 {
			t.Fatalf("loadConfig() defaults = %#v", config)
		}
	})

	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "zero concurrency",
			yaml:    "concurrency: 0\n",
			wantErr: "concurrency must be between",
		},
		{
			name:    "null collection config",
			yaml:    "concurrency: 10\ncollection: null\n",
			wantErr: "collection configuration is required",
		},
		{
			name:    "unknown collection key",
			yaml:    "concurrency: 10\ncollection:\n  default_profile: default\n  defaultprofile: other\n  max_concurrent: 5\n",
			wantErr: "field defaultprofile not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(ds.RootDir, strings.ReplaceAll(tt.name, " ", "-")+".yaml")
			if err := os.WriteFile(path, []byte(tt.yaml), 0600); err != nil {
				t.Fatalf("WriteFile() error = %v", err)
			}
			if _, err := ds.loadConfig(path); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("loadConfig() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestConfigRoundTripUsesCanonicalKeysAndDurations(t *testing.T) {
	ds := &Store{RootDir: t.TempDir()}
	path := filepath.Join(ds.RootDir, "roundtrip.yaml")
	want := &config.Config{
		DataDir:     ds.RootDir,
		Concurrency: 7,
		Collection: &config.CollectionConfig{
			DefaultProfile: "default",
			MaxConcurrent:  3,
		},
	}

	if err := ds.saveConfig(want, path); err != nil {
		t.Fatalf("saveConfig() error = %v", err)
	}
	encoded, err := os.ReadFile(path) //nolint:gosec // The test created this temporary path.
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	for _, expected := range []string{"default_profile: default", "max_concurrent: 3"} {
		if !strings.Contains(string(encoded), expected) {
			t.Errorf("saved config missing %q:\n%s", expected, encoded)
		}
	}

	got, err := ds.loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig() error = %v", err)
	}
	if got.Concurrency != want.Concurrency || got.Collection.DefaultProfile != want.Collection.DefaultProfile || got.Collection.MaxConcurrent != want.Collection.MaxConcurrent {
		t.Fatalf("round trip config = %#v, want %#v", got, want)
	}
}

func TestCollectionProfileLifecycle(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.DB.Close() })

	profile := &config.Profile{
		Name:        "test-profile",
		Description: "Test profile",
		Files:       []config.FileTarget{{Path: "/etc/passwd", Description: "Users"}},
		Commands:    []config.CommandTarget{{Name: "whoami", Command: "whoami", Description: "User", TimeoutSeconds: 5}},
	}
	profilePath := filepath.Join(store.GetProfilesDir(), "test-profile.yaml")
	data, err := yaml.Marshal(profile)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	if err := os.WriteFile(profilePath, data, 0600); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	loaded, err := store.LoadCollectionProfile("test-profile")
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if loaded.Name != "test-profile" || len(loaded.Files) != 1 {
		t.Fatalf("loaded profile = %+v", loaded)
	}

	profiles, err := store.ListCollectionProfiles()
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	found := false
	for _, name := range profiles {
		if name == "test-profile" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("test-profile not found in %v", profiles)
	}

	if err := os.Remove(profilePath); err != nil {
		t.Fatalf("remove profile: %v", err)
	}
	profiles, err = store.ListCollectionProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range profiles {
		if name == "test-profile" {
			t.Fatal("deleted profile still listed")
		}
	}
}
