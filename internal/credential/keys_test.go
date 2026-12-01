package credential

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/testfixture"
)

func TestIsPrivateKey(t *testing.T) {
	tests := []struct {
		input    string
		expected bool
	}{
		{"password123", false},
		{"-----BEGIN RSA PRIVATE KEY-----", true},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", true},
		{testfixture.PrivateKey, true},
		{"", false},
	}

	for _, tt := range tests {
		result := IsPrivateKey(tt.input)
		if result != tt.expected {
			t.Errorf("isPrivateKey(%q) = %v, want %v", tt.input[:20], result, tt.expected)
		}
	}
}

func TestComputeKeyFingerprint(t *testing.T) {
	fp, err := ComputeKeyFingerprint(testfixture.PrivateKey)
	if err != nil {
		t.Fatalf("ComputeKeyFingerprint() error = %v", err)
	}

	if !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("ComputeKeyFingerprint() = %q, expected SHA256: prefix", fp)
	}

	_, err = ComputeKeyFingerprint("not a valid key")
	if err == nil {
		t.Error("ComputeKeyFingerprint(invalid) expected error, got nil")
	}
}

func TestDetectType(t *testing.T) {
	tests := []struct {
		name          string
		password      string
		expectedType  string
		expectedHasFp bool
	}{
		{
			name:          "password",
			password:      "mypassword123",
			expectedType:  "password",
			expectedHasFp: false,
		},
		{
			name:          "ssh key",
			password:      testfixture.PrivateKey,
			expectedType:  "key",
			expectedHasFp: true,
		},
		{
			name:          "encrypted ssh key",
			password:      testfixture.EncryptedPrivateKey,
			expectedType:  "encrypted_key",
			expectedHasFp: false,
		},
		{
			name:          "invalid key format",
			password:      strings.Join([]string{"-----BEGIN RSA", " PRIVATE KEY-----\ninvalid\n-----END"}, ""),
			expectedType:  "password",
			expectedHasFp: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			credType, fingerprint := DetectType(tt.password)

			if credType != tt.expectedType {
				t.Errorf("DetectType() type = %q, want %q", credType, tt.expectedType)
			}

			hasFp := fingerprint != ""
			if hasFp != tt.expectedHasFp {
				t.Errorf("DetectType() has fingerprint = %v, want %v", hasFp, tt.expectedHasFp)
			}

			if tt.expectedHasFp && !strings.HasPrefix(fingerprint, "SHA256:") {
				t.Errorf("DetectType() fingerprint = %q, expected SHA256: prefix", fingerprint)
			}
		})
	}
}

func TestDecryptPrivateKey(t *testing.T) {
	decrypted, err := DecryptPrivateKey(testfixture.EncryptedPrivateKey, "testpass")
	if err != nil {
		t.Fatalf("DecryptPrivateKey failed: %v", err)
	}

	credType, fp := DetectType(decrypted)
	if credType != "key" {
		t.Errorf("Decrypted key was not detected as 'key', got %q", credType)
	}
	if fp == "" {
		t.Errorf("Decrypted key fingerprint was empty")
	}

	_, err = DecryptPrivateKey(testfixture.EncryptedPrivateKey, "wrongpass")
	if err == nil {
		t.Errorf("DecryptPrivateKey with wrong passphrase should have failed")
	}
}

func TestParseKeyDetailsReportsEd25519Bits(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(privateKey, "")
	if err != nil {
		t.Fatal(err)
	}
	details, err := ParseKeyDetails(string(pem.EncodeToMemory(block)))
	if err != nil {
		t.Fatalf("ParseKeyDetails(ed25519) error = %v", err)
	}
	if details.Type != ssh.KeyAlgoED25519 || details.SizeBits != 256 || !strings.HasPrefix(details.Fingerprint, "SHA256:") {
		t.Fatalf("unexpected ed25519 key details: %+v", details)
	}
}
