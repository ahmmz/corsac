package workspace

import "testing"

func TestFileURI(t *testing.T) {
	if got, want := fileURI("/tmp/a?b#c/corsac.db"), "file:///tmp/a%3Fb%23c/corsac.db"; got != want {
		t.Errorf("unix URI = %q, want %q", got, want)
	}
	if got, want := fileURI("C:/Users/me/a#b/corsac.db"), "file:///C:/Users/me/a%23b/corsac.db"; got != want {
		t.Errorf("windows drive URI = %q, want %q", got, want)
	}
}
