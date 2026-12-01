package remote

import (
	"context"
	"crypto/md5" //nolint:gosec // G501: MD5 is the HASSH spec's digest, not a security use
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/testfixture"
)

// buildKexInitPacket builds an unencrypted SSH binary packet that carries a
// KEXINIT payload with the given name-lists. The order of the ten lists follows
// RFC 4253.
func buildKexInitPacket(kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C string) []byte {
	payload := []byte{sshMsgKexInit}
	payload = append(payload, make([]byte, 16)...) // cookie
	for _, list := range []string{kex, hostKey, encC2S, encS2C, macC2S, macS2C, compC2S, compS2C, "", ""} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(list))) //nolint:gosec // G115: test fixture length, always small
		payload = append(payload, length[:]...)
		payload = append(payload, []byte(list)...)
	}
	payload = append(payload, 0) // first_kex_packet_follows
	payload = append(payload, make([]byte, 4)...)

	// Frame: 4-byte packet length, 1-byte padding length, payload, padding
	const padding = 8
	packetLen := 1 + len(payload) + padding
	packet := make([]byte, 0, 4+packetLen)
	var lenField [4]byte
	binary.BigEndian.PutUint32(lenField[:], uint32(packetLen)) //nolint:gosec // G115: test fixture length, always small
	packet = append(packet, lenField[:]...)
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	packet = append(packet, make([]byte, padding)...)
	return packet
}

// serveKexInit runs a minimal SSH server that sends a version line and a KEXINIT
// packet, then stops.
func serveKexInit(conn net.Conn, version string, packet []byte) {
	defer func() { _ = conn.Close() }()
	// Read the client version line first
	one := make([]byte, 1)
	for {
		n, err := conn.Read(one)
		if n == 1 && one[0] == '\n' {
			break
		}
		if err != nil {
			return
		}
	}
	_, _ = io.WriteString(conn, version+"\r\n")
	_, _ = conn.Write(packet)
}

func TestGrabHASSHComputesServerFingerprint(t *testing.T) {
	kex := "curve25519-sha256,ecdh-sha2-nistp256"
	enc := "chacha20-poly1305@openssh.com,aes128-ctr"
	mac := "umac-64-etm@openssh.com,hmac-sha2-256"
	comp := "none,zlib@openssh.com"
	packet := buildKexInitPacket(kex, "rsa-sha2-512,ssh-ed25519", enc, enc, mac, mac, comp, comp)

	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		serveKexInit(conn, "SSH-2.0-OpenSSH_9.6", packet)
	}}

	result, err := grabHASSH(context.Background(), dialer, testScanTarget(t), time.Second)
	if err != nil {
		t.Fatalf("GrabHASSH failed: %v", err)
	}

	wantFields := strings.Join([]string{kex, enc, mac, comp}, ";")
	want := md5.Sum([]byte(wantFields)) //nolint:gosec // G401: MD5 is the HASSH spec's digest, not a security use
	if result.Server != hex.EncodeToString(want[:]) {
		t.Fatalf("hasshServer = %q, want %q", result.Server, hex.EncodeToString(want[:]))
	}
	if len(result.KexAlgos) != 2 || result.KexAlgos[0] != "curve25519-sha256" {
		t.Fatalf("unexpected kex list: %v", result.KexAlgos)
	}
}

func TestGrabHASSHSkipsPreBannerAndIgnorePackets(t *testing.T) {
	packet := buildKexInitPacket("curve25519-sha256", "ssh-ed25519",
		"chacha20-poly1305@openssh.com", "chacha20-poly1305@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none")

	dialer := &testfixture.PipeDialer{Serve: func(conn net.Conn) {
		defer func() { _ = conn.Close() }()
		one := make([]byte, 1)
		for {
			n, err := conn.Read(one)
			if n == 1 && one[0] == '\n' {
				break
			}
			if err != nil {
				return
			}
		}
		// A pre-banner line, then the version, then the KEXINIT.
		_, _ = io.WriteString(conn, "hello from the server\r\n")
		_, _ = io.WriteString(conn, "SSH-2.0-OpenSSH_9.6\r\n")
		_, _ = conn.Write(packet)
	}}

	result, err := grabHASSH(context.Background(), dialer, testScanTarget(t), time.Second)
	if err != nil {
		t.Fatalf("GrabHASSH failed: %v", err)
	}
	if result.Server == "" {
		t.Fatal("expected a fingerprint after skipping the pre-banner line")
	}
}

func TestIsHoneypotByHASSH(t *testing.T) {
	openSSH := hasshResult{
		Server:        "abc",
		KexAlgos:      []string{"curve25519-sha256", "ecdh-sha2-nistp256"},
		CiphersServer: []string{"chacha20-poly1305@openssh.com", "aes128-ctr"},
	}
	// Twisted Conch (Cowrie) offers an older set with no modern OpenSSH marker
	conch := hasshResult{
		Server:        "def",
		KexAlgos:      []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"},
		CiphersServer: []string{"aes256-ctr", "aes128-ctr"},
	}

	tests := []struct {
		name   string
		banner string
		hassh  hasshResult
		want   bool
	}{
		{"real OpenSSH", "SSH-2.0-OpenSSH_9.6", openSSH, false},
		{"honeypot claims OpenSSH", "SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2", conch, true},
		{"non-OpenSSH banner is left alone", "SSH-2.0-dropbear_2022.83", conch, false},
		{"no fingerprint", "SSH-2.0-OpenSSH_9.6", hasshResult{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isHoneypotByHASSH(tt.banner, tt.hassh); got != tt.want {
				t.Fatalf("isHoneypotByHASSH(%q) = %v, want %v", tt.banner, got, tt.want)
			}
		})
	}
}
