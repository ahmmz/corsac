package workspace

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ahmmz/corsac/internal/files"
)

// SaveReconTargets replaces the sorted passive-discovery input file.
func (s *Store) SaveReconTargets(targets []string) (string, error) {
	path := filepath.Join(s.RootDir, "temp", "recon-targets.txt")
	sorted := append([]string(nil), targets...)
	sort.Strings(sorted)
	if err := files.AtomicWriteFileWithinRoot(s.RootDir, path, []byte(strings.Join(sorted, "\n")+"\n"), 0600); err != nil {
		return "", fmt.Errorf("save discovered target list: %w", err)
	}
	return path, nil
}
