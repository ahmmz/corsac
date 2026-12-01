package remote

import (
	"strings"
)

// openSSHKexMarkers lists key-exchange methods that a current OpenSSH server
// always offers. A server whose banner claims OpenSSH but whose KEXINIT offers
// none of these is probably a honeypot. Cowrie and Kippo run on Python Twisted
// Conch, which advertises an older key-exchange set without these.
var openSSHKexMarkers = []string{
	"curve25519-sha256",
	"curve25519-sha256@libssh.org",
	"sntrup761x25519-sha512@openssh.com",
	"sntrup761x25519-sha512",
}

// openSSHCipherMarker is a cipher that a current OpenSSH server always offers.
const openSSHCipherMarker = "chacha20-poly1305@openssh.com"

func bannerClaimsOpenSSH(banner string) bool {
	return strings.Contains(banner, "OpenSSH")
}

// isHoneypotByHASSH reports whether the algorithm set does not match the OpenSSH
// version the banner claims. A server that claims OpenSSH but offers none of
// the modern OpenSSH markers is treated as a honeypot.
func isHoneypotByHASSH(banner string, hassh hasshResult) bool {
	if hassh.Server == "" {
		return false
	}
	if !bannerClaimsOpenSSH(banner) {
		return false
	}
	for _, kex := range hassh.KexAlgos {
		for _, marker := range openSSHKexMarkers {
			if kex == marker {
				return false
			}
		}
	}
	for _, cipher := range hassh.CiphersServer {
		if cipher == openSSHCipherMarker {
			return false
		}
	}
	return true
}

func isSuspiciousBanner(banner string) bool {
	// Pre-4.0 OpenSSH (before 2006), common in honeypots like ssh-faker.
	suspiciousVersions := []string{
		"OpenSSH_3.", // 2003-2004
		"OpenSSH_2.", // 2001-2002
		"OpenSSH_1.", // 1999-2000
	}

	for _, ver := range suspiciousVersions {
		if strings.Contains(banner, ver) {
			return true
		}
	}

	// SSH-1.x protocol (deprecated since 2001)
	if strings.HasPrefix(banner, "SSH-1.99") || strings.HasPrefix(banner, "SSH-1.5") {
		return true
	}

	return false
}
