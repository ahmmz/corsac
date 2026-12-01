// Package workspace manages local data directories, configuration and exports.
package workspace

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"

	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
)

type Store struct {
	RootDir string
	DB      *store.DB
	Config  *config.Config
}

func Open(rootDir string) (*Store, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve absolute path for root directory: %w", err)
	}

	ds := &Store{
		RootDir: absRoot,
	}

	if err := ds.EnsureDirs(); err != nil {
		return nil, err
	}

	config, err := ds.loadOrCreateConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load configuration: %w", err)
	}

	if config.DataDir != absRoot {
		log.Debug().Str("configured_path", config.DataDir).Str("root", absRoot).Msg("data directory configuration synchronized")
		config.DataDir = absRoot
		if err := ds.saveConfig(config, ds.GetConfigPath()); err != nil {
			return nil, fmt.Errorf("sync config data_dir: %w", err)
		}
	}
	ds.Config = config

	dbPath := filepath.Join(absRoot, "corsac.db")

	db, err := store.Open(fileURI(dbPath))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize database: %w", err)
	}

	if err := db.Init(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	ds.DB = db

	return ds, nil
}

// fileURI builds a canonical file:/// SQLite URI so Windows drive paths do not
// get parsed as a URI authority and '?'/'#' are percent-escaped.
func fileURI(path string) string {
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

func (s *Store) EnsureDirs() error {
	dirs := []string{
		s.RootDir,
		filepath.Join(s.RootDir, "profiles"),
		filepath.Join(s.RootDir, "collection"),
		filepath.Join(s.RootDir, "reports"),
		filepath.Join(s.RootDir, "temp"),
		filepath.Join(s.RootDir, "upload"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}

	return nil
}

func (s *Store) loadOrCreateConfig() (*config.Config, error) {
	configPath := s.GetConfigPath()

	if _, err := os.Stat(configPath); err == nil {
		return s.loadConfig(configPath)
	}

	cfg := &config.Config{
		DataDir:     s.RootDir,
		Concurrency: 10,
		Collection:  config.DefaultCollectionConfig(),
	}

	if err := s.saveConfig(cfg, configPath); err != nil {
		return nil, fmt.Errorf("failed to save default config: %w", err)
	}

	return cfg, nil
}

func (s *Store) loadConfig(path string) (*config.Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The caller supplies a validated configuration path.
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	return config.Parse(data)
}

func (s *Store) saveConfig(cfg *config.Config, path string) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0600); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// GetCollectionPath separates evidence from direct and proxied hosts.
func (s *Store) GetCollectionPath(addr, scope string) string {
	return CollectionHostPath(filepath.Join(s.RootDir, "collection"), addr, scope)
}

func CollectionHostPath(base, addr, scope string) string {
	scope = target.NormalizeScopeID(scope)
	if scope != target.LocalScopeID {
		scope = fmt.Sprintf("proxy-%x", sha256.Sum256([]byte(scope)))
	}
	return filepath.Join(base, scope, files.SafeHostDirName(addr))
}

func (s *Store) GetConfigPath() string {
	return filepath.Join(s.RootDir, "corsac.yaml")
}

func (s *Store) GetProfilesDir() string {
	return filepath.Join(s.RootDir, "profiles")
}

func (s *Store) GetUploadDir() string {
	return filepath.Join(s.RootDir, "upload")
}

// LoadCollectionProfile loads a collection profile by name. An empty or
// "default" name selects the built-in profile, and any other requested profile
// fails closed.
func (s *Store) LoadCollectionProfile(name string) (*config.Profile, error) {
	if name == "" || name == "default" {
		return config.DefaultProfile(), nil
	}

	if !fs.ValidPath(name) || strings.Contains(name, `\`) {
		return nil, fmt.Errorf("invalid collection profile name %q", name)
	}

	candidate := filepath.Join(s.GetProfilesDir(), filepath.FromSlash(name)+".yaml")
	profile, err := s.loadProfileFromFile(candidate)
	if err == nil {
		return profile, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("failed to load collection profile %q: %w", name, err)
	}

	return nil, fmt.Errorf("collection profile %q not found", name)
}

func (s *Store) loadProfileFromFile(path string) (*config.Profile, error) {
	data, err := os.ReadFile(path) //nolint:gosec // Profile resolution limits this path to configured profile directories.
	if err != nil {
		return nil, err
	}

	return config.ParseProfile(data)
}

func (s *Store) ListCollectionProfiles() ([]string, error) {
	profilesDir := s.GetProfilesDir()

	var profiles []string
	profiles = append(profiles, "default")

	entries, err := os.ReadDir(profilesDir)
	if err == nil {
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == ".yaml" {
				name := entry.Name()[:len(entry.Name())-5]
				if name != "default" {
					profiles = append(profiles, name)
				}
			}
		}
	}

	return profiles, nil
}
