package remote

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/target"
)

func TestEffectiveProxyHostPrecedence(t *testing.T) {
	for _, test := range []struct{ explicit, stored, want string }{
		{"", "", ""}, {"", target.LocalScopeID, ""}, {"", "jump:22", "jump:22"},
		{"selected:22", "", "selected:22"}, {"selected:22", "jump:22", "selected:22"},
	} {
		if got := EffectiveProxyHost(test.explicit, test.stored); got != test.want {
			t.Fatalf("effective proxy=%q, want %q", got, test.want)
		}
	}
}

func TestDialProxyWithContextClosesLateConnection(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	releaseDial := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()

	conn, err := dialAsync(ctx, func() (net.Conn, error) {
		<-releaseDial
		return client, nil
	})
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial result = %v, %v", conn, err)
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	close(releaseDial)
	buffer := make([]byte, 1)
	if _, err := peer.Read(buffer); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection was not closed: %v", err)
	}
}

func TestNewProxyDialerRequiresHostFingerprintBeforeDial(t *testing.T) {
	dialer, err := NewProxyDialer(context.Background(), "192.0.2.1:22", "root", nil, "", 1)
	if dialer != nil {
		t.Fatal("proxy dialer was returned without a host-key fingerprint")
	}
	if !errors.Is(err, ErrHostKeyFingerprintRequired) {
		t.Fatalf("got error %v, want required-fingerprint error", err)
	}
}
