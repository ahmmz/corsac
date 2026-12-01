package credential

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// IsPrivateKey reports whether the string looks like an SSH private key rather
// than a password. It only checks for the PEM header prefix and does not
// validate the key. Key parsing supplies that validation later in the
// authentication path.
func IsPrivateKey(s string) bool {
	return strings.HasPrefix(s, "-----BEGIN")
}

func ComputeKeyFingerprint(privateKey string) (string, error) {
	signer, err := ssh.ParsePrivateKey([]byte(privateKey))
	if err != nil {
		return "", err
	}
	publicKey := signer.PublicKey()
	return ssh.FingerprintSHA256(publicKey), nil
}

// DetectType classifies a credential as a password or SSH key and
// returns the type and, for keys, the fingerprint.
func DetectType(credential string) (credType string, fingerprint string) {
	if IsPrivateKey(credential) {
		fp, err := ComputeKeyFingerprint(credential)
		if err != nil {
			var passphraseError *ssh.PassphraseMissingError
			if errors.As(err, &passphraseError) {
				return "encrypted_key", ""
			}
			// Unparseable key: treat as a password.
			return "password", ""
		}
		return "key", fp
	}
	return "password", ""
}

func IsSSHPublicKey(value string) bool {
	_, _, _, _, err := ssh.ParseAuthorizedKey([]byte(value))
	return err == nil
}

// DecryptPrivateKey attempts to decrypt a passphrase-protected SSH private key.
// It returns the unencrypted PEM string on success.
func DecryptPrivateKey(privateKey string, passphrase string) (string, error) {
	rawKey, err := ssh.ParseRawPrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
	if err != nil {
		return "", err
	}

	block, err := ssh.MarshalPrivateKey(rawKey, "")
	if err != nil {
		return "", fmt.Errorf("failed to marshal decrypted key: %w", err)
	}

	return string(pem.EncodeToMemory(block)), nil
}

type KeyDetails struct {
	Type        string
	SizeBits    int
	Encrypted   bool
	Fingerprint string
	PublicKey   string
}

func ParseKeyDetails(privateKey string) (KeyDetails, error) {
	details := KeyDetails{}

	signer, err := ssh.ParsePrivateKey([]byte(privateKey))
	if err != nil {
		var passphraseError *ssh.PassphraseMissingError
		if errors.As(err, &passphraseError) {
			details.Encrypted = true
			return details, err
		}
		return details, err
	}

	pub := signer.PublicKey()
	details.Type = pub.Type()
	details.Fingerprint = ssh.FingerprintSHA256(pub)
	details.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))

	raw, err := ssh.ParseRawPrivateKey([]byte(privateKey))
	if err == nil {
		switch k := raw.(type) {
		case *rsa.PrivateKey:
			details.SizeBits = k.N.BitLen()
		case *ecdsa.PrivateKey:
			details.SizeBits = k.Curve.Params().BitSize
		case ed25519.PrivateKey, *ed25519.PrivateKey:
			details.SizeBits = 256
		}
	}

	return details, nil
}
