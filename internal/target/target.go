// Package target parses endpoint identities and enumerates bounded host sets.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const LocalScopeID = "local"

// Endpoint is the canonical identity used by discovery and scan pipelines.
// The database stores HostPort() and ScopeID separately.
type Endpoint struct {
	Address string
	Port    uint16
	ScopeID string
}

func New(address string, port int, scopeID string) (Endpoint, error) {
	address = canonicalHost(address)
	if err := validateTargetAddress(address); err != nil {
		return Endpoint{}, err
	}
	if port < 1 || port > 65535 {
		return Endpoint{}, fmt.Errorf("target port must be between 1 and 65535: %d", port)
	}
	scopeID = strings.TrimSpace(scopeID)
	if scopeID == "" {
		return Endpoint{}, errors.New("target scope ID is required")
	}
	return Endpoint{Address: address, Port: uint16(port), ScopeID: scopeID}, nil
}

func (e Endpoint) HostPort() string {
	return net.JoinHostPort(e.Address, fmt.Sprintf("%d", e.Port))
}

// Parse converts the database/CLI endpoint representation back into the
// typed identity used by discovery and filtering.
func Parse(endpoint, scopeID string) (Endpoint, error) {
	address, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		return Endpoint{}, fmt.Errorf("invalid target endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return Endpoint{}, fmt.Errorf("invalid target port %q: %w", portText, err)
	}
	return New(address, port, NormalizeScopeID(scopeID))
}

func validateTargetAddress(address string) error {
	if address == "" {
		return errors.New("target address is required")
	}
	if _, err := netip.ParseAddr(address); err == nil {
		return nil
	}
	if len(address) > 253 {
		return fmt.Errorf("target hostname exceeds 253 characters: %q", address)
	}
	if strings.ContainsAny(address, " \t\r\n/[]:") {
		return fmt.Errorf("invalid target address %q", address)
	}
	for _, label := range strings.Split(address, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid target hostname %q", address)
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < 'A' || character > 'Z') &&
				(character < '0' || character > '9') && character != '-' {
				return fmt.Errorf("invalid target hostname %q", address)
			}
		}
	}
	return nil
}

func NormalizeScopeID(scopeID string) string {
	if strings.TrimSpace(scopeID) == "" {
		return LocalScopeID
	}
	return strings.TrimSpace(scopeID)
}

// EndpointLookupPattern returns an exact database value and a LIKE pattern.
// A bare host matches every stored port. An endpoint with a port matches only
// itself. IPv6 literals are canonicalized and bracketed as stored by
// net.JoinHostPort.
func EndpointLookupPattern(input string) (string, string) {
	input = strings.TrimSpace(input)
	if _, _, err := net.SplitHostPort(input); err == nil {
		return input, escapeLikePattern(input)
	}
	host := canonicalHost(input)
	prefix := net.JoinHostPort(host, "")
	return input, escapeLikePattern(prefix) + "%"
}

func escapeLikePattern(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(value)
}

func canonicalHost(host string) string {
	host = strings.TrimSpace(host)
	if address, err := netip.ParseAddr(host); err == nil {
		return address.String()
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// AddressLookupKey normalizes a hostname or IP address for use as a map key.
// It does not represent an SSH host key.
func AddressLookupKey(host string) string {
	return strings.ToLower(canonicalHost(host))
}
