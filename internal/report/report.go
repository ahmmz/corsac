// Package report projects persisted host and credential state.
package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/workspace"
)

// Service is a read-only projection over persisted scan and credential state.
type Service struct {
	ds *workspace.Store
}

func New(ds *workspace.Store) *Service {
	return &Service{ds: ds}
}

type Report struct {
	DiscoveredHosts     []host.Record `json:"discovered_hosts"`
	DiscoveredHostCount int           `json:"discovered_host_count"`

	SharedHostKeys     map[string][]host.Record `json:"shared_host_keys"`
	SharedHostKeyCount int                      `json:"shared_host_key_count"`

	// Each entry represents credentials validated for a specific host.
	// Counts describe stored entries and distinct hosts, not authentication events.
	ValidCredentials               []credential.Access `json:"valid_credentials"`
	ValidCredentialCount           int                 `json:"valid_credential_count"`
	HostsWithValidCredentialsCount int                 `json:"hosts_with_valid_credentials_count"`
}

type hostIdentity struct {
	scope   string
	address string
}

// DiscoveredHostsWithValidCredentialsCount counts discovered endpoint/scope
// identities that have at least one recorded successful login.
func (report Report) DiscoveredHostsWithValidCredentialsCount() int {
	discovered := make(map[hostIdentity]bool, len(report.DiscoveredHosts))
	for _, record := range report.DiscoveredHosts {
		discovered[hostIdentity{scope: record.ProxyScope, address: record.Address}] = true
	}
	covered := make(map[hostIdentity]struct{})
	for _, access := range report.ValidCredentials {
		identity := hostIdentity{scope: access.ProxyScope, address: access.Address}
		if discovered[identity] {
			covered[identity] = struct{}{}
		}
	}
	return len(covered)
}

// CredentialCoverageRate is the percentage of discovered hosts with valid access.
func (report Report) CredentialCoverageRate() float64 {
	if report.DiscoveredHostCount <= 0 {
		return 0
	}
	return float64(report.DiscoveredHostsWithValidCredentialsCount()) / float64(report.DiscoveredHostCount) * 100
}

func (s *Service) SharedHostKeys(proxyScope string) (map[string][]host.Record, error) {
	hosts, err := s.ds.DB.GetDiscoveredHosts(proxyScope)
	if err != nil {
		return nil, fmt.Errorf("query discovered hosts: %w", err)
	}
	return sharedHostKeys(hosts, proxyScope), nil
}

type HostKeyEvidence struct {
	StoredHosts   int
	Hosts         int
	HostsWithKeys int
}

func (s *Service) HostKeyEvidence(proxyScope string) (HostKeyEvidence, error) {
	hosts, err := s.ds.DB.GetKnownHosts()
	if err != nil {
		return HostKeyEvidence{}, fmt.Errorf("host key evidence: %w", err)
	}
	evidence := HostKeyEvidence{StoredHosts: len(hosts)}
	for _, record := range hosts {
		if proxyScope != "" && record.ProxyScope != proxyScope {
			continue
		}
		evidence.Hosts++
		if strings.TrimSpace(record.Fingerprint) != "" {
			evidence.HostsWithKeys++
		}
	}
	return evidence, nil
}

func sharedHostKeys(hosts []host.Record, proxyScope string) map[string][]host.Record {
	type groupIdentity struct{ scope, fingerprint string }
	groups := make(map[groupIdentity][]host.Record)
	seen := make(map[hostIdentity]bool, len(hosts))
	for _, record := range hosts {
		if strings.TrimSpace(record.Fingerprint) == "" {
			continue
		}
		identity := hostIdentity{scope: record.ProxyScope, address: record.Address}
		if seen[identity] {
			continue
		}
		seen[identity] = true
		key := groupIdentity{scope: record.ProxyScope, fingerprint: record.Fingerprint}
		groups[key] = append(groups[key], record)
	}
	shared := make(map[string][]host.Record)
	for key, members := range groups {
		if len(members) < 2 {
			continue
		}
		sort.Slice(members, func(i, j int) bool { return members[i].Address < members[j].Address })
		encodedKey := key.fingerprint
		if proxyScope == "" {
			encodedKey = fmt.Sprintf("scope=%s fingerprint=%s", key.scope, key.fingerprint)
		}
		shared[encodedKey] = members
	}
	return shared
}

func (s *Service) GetValidCredentials(proxyScope string) ([]credential.Access, error) {
	return s.ds.DB.GetValidCredentials(proxyScope)
}

func (s *Service) GetReport(proxyScope string) (Report, error) {
	var rep Report
	var err error
	rep.DiscoveredHosts, err = s.ds.DB.GetDiscoveredHosts(proxyScope)
	if err != nil {
		return rep, err
	}
	rep.DiscoveredHostCount = len(rep.DiscoveredHosts)

	rep.SharedHostKeys = sharedHostKeys(rep.DiscoveredHosts, proxyScope)
	rep.SharedHostKeyCount = len(rep.SharedHostKeys)

	rep.ValidCredentials, err = s.ds.DB.GetValidCredentials(proxyScope)
	if err != nil {
		return rep, err
	}
	rep.ValidCredentialCount = len(rep.ValidCredentials)
	hostsWithValidCredentials := make(map[hostIdentity]struct{})
	for _, item := range rep.ValidCredentials {
		hostsWithValidCredentials[hostIdentity{scope: item.ProxyScope, address: item.Address}] = struct{}{}
	}
	rep.HostsWithValidCredentialsCount = len(hostsWithValidCredentials)

	return rep, nil
}
