package remote

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/testfixture"
)

func TestSSHAuthAttemptContextRejectsCancelledAttemptBeforeDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := SSHAuthAttempt(ctx, NewDirectDialer(), "192.0.2.1:22", "root", "secret", "SHA256:test", time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got error %v, want context cancellation", err)
	}
}

func TestPinnedHostKeyCallback(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	expected := ssh.FingerprintSHA256(signer.PublicKey())
	callback, err := PinnedHostKeyCallback(expected)
	if err != nil {
		t.Fatal(err)
	}
	if err := callback("host.example:22", &net.TCPAddr{}, signer.PublicKey()); err != nil {
		t.Fatalf("matching key rejected: %v", err)
	}

	callback, err = PinnedHostKeyCallback("SHA256:wrong")
	if err != nil {
		t.Fatal(err)
	}
	err = callback("host.example:22", &net.TCPAddr{}, signer.PublicKey())
	var mismatch *HostKeyMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("got error %v, want HostKeyMismatchError", err)
	}
	if mismatch.Expected != "SHA256:wrong" || mismatch.Actual != expected {
		t.Fatalf("unexpected mismatch details: %+v", mismatch)
	}

	if _, err := PinnedHostKeyCallback("  "); !errors.Is(err, ErrHostKeyFingerprintRequired) {
		t.Fatalf("got error %v, want required-fingerprint error", err)
	}
}

func TestDialRejectsMismatchedHostKey(t *testing.T) {
	signer, err := ssh.ParsePrivateKey([]byte(testfixture.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	serverConfig.AddHostKey(signer)
	dialer := &testfixture.PipeDialer{Buffered: true, Serve: func(conn net.Conn) {
		serverConn, _, _, _ := ssh.NewServerConn(conn, serverConfig)
		if serverConn != nil {
			_ = serverConn.Close()
		}
	}}
	callback, err := PinnedHostKeyCallback("SHA256:wrong")
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("secret")},
		HostKeyCallback: callback,
		Timeout:         time.Second,
	}
	client, err := DialWithDeadline(context.Background(), dialer, "tcp", "host.example:22", config)
	if client != nil {
		_ = client.Close()
		t.Fatal("SSH client accepted a mismatched host key")
	}
	if !IsHostKeyTrustError(err) {
		t.Fatalf("got error %v, want host-key trust error", err)
	}
}

func TestIsRejectedCredentialError(t *testing.T) {
	tests := []struct {
		name          string
		err           error
		authAttempted bool
		want          bool
	}{
		{"unable to authenticate", errors.New("ssh: unable to authenticate, attempted methods [none password]"), true, true},
		{"authentication failed", errors.New("authentication failed"), true, true},
		{"permission denied", errors.New("permission denied"), true, true},
		{"explicit rejection without auth attempted", errors.New("ssh: unable to authenticate, attempted methods [none]"), false, true},
		{"handshake EOF after auth attempted", errors.New("ssh: handshake failed: EOF"), true, true},
		{"handshake reset after auth attempted", errors.New("ssh: handshake failed: read tcp 10.0.0.1:22: connection reset by peer"), true, true},
		{"handshake EOF before auth is transient", errors.New("ssh: handshake failed: EOF"), false, false},
		{"handshake reset before auth is transient", errors.New("ssh: handshake failed: read tcp 10.0.0.1:22: connection reset by peer"), false, false},
		{"handshake failed without disconnect", errors.New("ssh: handshake failed: host key mismatch"), true, false},
		{"connection refused", errors.New("dial tcp 10.0.0.1:22: connect: connection refused"), true, false},
		{"timeout", errors.New("dial tcp 10.0.0.1:22: i/o timeout"), true, false},
		{"unrelated error", errors.New("proxy scope not found"), true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isRejectedCredentialError(tt.err, tt.authAttempted); got != tt.want {
				t.Errorf("isRejectedCredentialError(%q, %v) = %v, want %v", tt.err, tt.authAttempted, got, tt.want)
			}
		})
	}
}

func TestIsFalsePositiveBanner(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{"genuine id output", "uid=0(root) gid=0(root) groups=0(root)", false},
		{"genuine non-root id output", "uid=1000(test) gid=1000(test) groups=1000(test)", false},
		{"exact device banner", "Auth User/Pass with PS...fail...Please reconnect", true},
		{"device banner within surrounding text", "\r\nAuth User/Pass with PS...fail...Please reconnect\r\n", true},
		{"empty output", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isFalsePositiveBanner(tt.output); got != tt.want {
				t.Errorf("isFalsePositiveBanner(%q) = %v, want %v", tt.output, got, tt.want)
			}
		})
	}
}

func TestIsSFTPOnly(t *testing.T) {
	tests := []struct {
		name   string
		banner string
		want   bool
	}{
		{"OpenSSH shell server", "SSH-2.0-OpenSSH_9.6", false},
		{"ProFTPD mod_sftp", "SSH-2.0-mod_sftp/1.1.0", true},
		{"CrushFTP", "SSH-2.0-CrushFTP", true},
		{"Serv-U", "SSH-2.0-Serv-U_15.1.6.25", true},
		{"MOVEit Transfer", "SSH-2.0-MOVEit_Transfer", true},
		{"empty banner", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSFTPOnly(tt.banner); got != tt.want {
				t.Errorf("isSFTPOnly(%q) = %v, want %v", tt.banner, got, tt.want)
			}
		})
	}
}

func TestBuildAuthMethods(t *testing.T) {
	tests := []struct {
		name        string
		secret      string
		wantMethods int
		wantErr     bool
	}{
		{"plain password", "hunter2", 1, false},
		{"empty password", "", 1, false},
		{"valid private key", testfixture.PrivateKey, 1, false},
		{"malformed private key", "-----BEGIN RSA PRIVATE KEY-----\nnot-a-key\n-----END RSA PRIVATE KEY-----\n", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			methods, err := buildAuthMethods(tt.secret)
			if (err != nil) != tt.wantErr {
				t.Fatalf("buildAuthMethods error = %v, wantErr %v", err, tt.wantErr)
			}
			if len(methods) != tt.wantMethods {
				t.Errorf("buildAuthMethods returned %d methods, want %d", len(methods), tt.wantMethods)
			}
		})
	}
}

func TestForwardingDestinations(t *testing.T) {
	tests := []struct {
		name string
		dest string
		want []string
	}{
		{
			name: "routable address adds loopback fallback",
			dest: "10.42.0.7:22",
			want: []string{"10.42.0.7:22", "127.0.0.1:22"},
		},
		{
			name: "loopback destination is not duplicated",
			dest: "127.0.0.1:22",
			want: []string{"127.0.0.1:22"},
		},
		{
			name: "hostname destination adds loopback fallback",
			dest: "alpine-sshd-test:2222",
			want: []string{"alpine-sshd-test:2222", "127.0.0.1:2222"},
		},
		{
			name: "invalid destination is returned unchanged",
			dest: "no-port",
			want: []string{"no-port"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := forwardingDestinations(tt.dest)
			if len(got) != len(tt.want) {
				t.Fatalf("forwardingDestinations(%q) = %v, want %v", tt.dest, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("forwardingDestinations(%q)[%d] = %q, want %q", tt.dest, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestSSHConfigUsesConfiguredClientVersion(t *testing.T) {
	config, err := SSHConfigForCredential(credential.Access{User: "root", Secret: "password", CredType: "password", Record: host.Record{Fingerprint: "SHA256:test"}})
	if err != nil {
		t.Fatal(err)
	}
	if config.ClientVersion != OpSecSSHClientVersion {
		t.Fatalf("client version = %q, want %q", config.ClientVersion, OpSecSSHClientVersion)
	}
	if _, err := SSHConfigForCredential(credential.Access{CredType: "unsupported"}); err == nil {
		t.Fatal("unsupported credential type succeeded")
	}
}
