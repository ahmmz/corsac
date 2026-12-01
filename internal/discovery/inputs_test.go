package discovery

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type brokenTargetReader struct{}

func (brokenTargetReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTargetSourcesAcceptCommentsAndReturnReadErrors(t *testing.T) {
	values, err := readTargetSource(context.Background(), strings.NewReader("# comment\n\n192.0.2.0/24\n host.example \n"))
	if err != nil || len(values) != 2 || values[1] != "host.example" {
		t.Fatalf("targets = %v, error = %v", values, err)
	}
	_, err = readTargetSource(context.Background(), brokenTargetReader{})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("error = %v", err)
	}
}

func TestReadSourcesCombinesFilesAndInjectedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets")
	if err := os.WriteFile(path, []byte("# file\n192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSources(context.Background(), []string{path, "-"}, strings.NewReader("host.example\n"))
	if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1", "host.example"}) {
		t.Fatalf("targets=%v error=%v", got, err)
	}
	_, err = ReadSources(context.Background(), []string{"-"}, brokenTargetReader{})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read error lost: %v", err)
	}
	_, err = ReadSources(context.Background(), []string{path + "-missing"}, strings.NewReader(""))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("open error lost: %v", err)
	}
}
func TestUniqueTargetsRetainsDiscoveryOrder(t *testing.T) {
	got := UniqueTargets([]NetworkTarget{{Target: "b", Source: "one"}, {Target: "a", Source: "two"}, {Target: "b", Source: "three"}})
	if !reflect.DeepEqual(got, []string{"b", "a"}) {
		t.Fatalf("unique targets=%v", got)
	}
}
