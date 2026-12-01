// Package discovery finds SSH services and updates the host inventory.
package discovery

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/batch"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

const hostBufferSize = 1024

// Service owns target expansion, SSH scanning, and discovery
// persistence. It has no credential-testing or reporting responsibility.
type Service struct {
	ds *workspace.Store
}

func New(ds *workspace.Store) *Service {
	return &Service{ds: ds}
}

type Summary struct {
	Added       int
	Updated     int
	Unchanged   int
	Skipped     int
	KnownBefore int
	Honeypots   int
	DurationMs  int64
	Scans       map[remote.ScanStatus]int
}

type Event struct {
	Address    string
	Scope      string
	Banner     string
	Status     string
	IsHoneypot bool
}

func joinInts(ints []int, sep string) string {
	var strInts []string
	for _, i := range ints {
		strInts = append(strInts, strconv.Itoa(i))
	}
	return strings.Join(strInts, sep)
}

// streamDiscoveryTargets streams typed targets and reports expansion errors
// separately because validation can fail after earlier targets were emitted.
func streamDiscoveryTargets(cfg Options) (<-chan target.Endpoint, <-chan error) {
	targets := make(chan target.Endpoint, hostBufferSize)
	expansionErrors := make(chan error, 1)
	log.Debug().Int("include_patterns", len(cfg.Include)).Int("exclude_patterns", len(cfg.Exclude)).
		Int("max_targets", cfg.MaxTargets).Str("ports", joinInts(cfg.Ports, ",")).Msg("host discovery started")
	go func() {
		defer close(targets)
		defer close(expansionErrors)

		var delay time.Duration
		if cfg.MaxRate > 0 {
			delay = time.Second / time.Duration(cfg.MaxRate)
			log.Debug().Int("connections_per_second", cfg.MaxRate).Dur("delay", delay).Msg("discovery rate limit enabled")
		}

		err := walkDiscoveryTargets(cfg, func(endpoint target.Endpoint) error {
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-cfg.Context.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					return cfg.Context.Err()
				case <-timer.C:
				}
			}
			select {
			case <-cfg.Context.Done():
				return cfg.Context.Err()
			case targets <- endpoint:
				return nil
			}
		})
		if err != nil {
			expansionErrors <- err
		}
	}()
	return targets, expansionErrors
}

// walkDiscoveryTargets merges expanded inputs and saved endpoints while applying
// one unique-host limit and deduplicating complete endpoint identities.
func walkDiscoveryTargets(cfg Options, yield func(target.Endpoint) error) error {
	seenHosts := make(map[string]bool) // true marks hosts emitted by supplied inputs
	emit := func(endpoint target.Endpoint, supplied bool) error {
		key := target.AddressLookupKey(endpoint.Address)
		if _, known := seenHosts[key]; !known {
			if len(seenHosts) >= cfg.MaxTargets {
				return fmt.Errorf("%w: maximum is %d", target.ErrLimitExceeded, cfg.MaxTargets)
			}
			seenHosts[key] = supplied
		}
		return yield(endpoint)
	}
	if len(cfg.Include) > 0 {
		if _, err := target.WalkEndpoints(cfg.Context, cfg.Include, cfg.Exclude, cfg.Ports, cfg.ProxyScope, cfg.MaxTargets, func(endpoint target.Endpoint) error {
			return emit(endpoint, true)
		}); err != nil {
			return err
		}
	}
	if len(cfg.SavedTargets) == 0 {
		return nil
	}
	expandedPorts := make(map[int]bool, len(cfg.Ports))
	for _, port := range cfg.Ports {
		expandedPorts[port] = true
	}
	seenSaved := make(map[target.Endpoint]struct{}, len(cfg.SavedTargets))
	emitSaved := func(endpoint target.Endpoint) error {
		if seenHosts[target.AddressLookupKey(endpoint.Address)] && expandedPorts[int(endpoint.Port)] {
			return nil
		}
		return emit(endpoint, false)
	}
	// This index retains only the saved inventory, never expanded input ranges.
	addresses := make([]string, 0, len(cfg.SavedTargets))
	byAddress := make(map[string][]target.Endpoint)
	for _, saved := range cfg.SavedTargets {
		if err := cfg.Context.Err(); err != nil {
			return err
		}
		endpoint, err := target.New(saved.Address, int(saved.Port), saved.ScopeID)
		if err != nil {
			return err
		}
		if endpoint.ScopeID != target.NormalizeScopeID(cfg.ProxyScope) {
			return fmt.Errorf("saved target %s belongs to scope %q, not %q", endpoint.HostPort(), endpoint.ScopeID, target.NormalizeScopeID(cfg.ProxyScope))
		}
		if _, exists := byAddress[endpoint.Address]; !exists {
			addresses = append(addresses, endpoint.Address)
		}
		if _, duplicate := seenSaved[endpoint]; !duplicate {
			seenSaved[endpoint] = struct{}{}
			byAddress[endpoint.Address] = append(byAddress[endpoint.Address], endpoint)
		}
	}
	if cfg.SavedTargetPorts != nil && len(cfg.SavedTargetPorts) == 0 {
		return fmt.Errorf("at least one target port is required")
	}
	overridePorts := make([]int, 0, len(cfg.SavedTargetPorts))
	seenPorts := make(map[int]bool)
	for _, port := range cfg.SavedTargetPorts {
		if port < 1 || port > 65535 {
			return fmt.Errorf("target port must be between 1 and 65535: %d", port)
		}
		if !seenPorts[port] {
			seenPorts[port] = true
			overridePorts = append(overridePorts, port)
		}
	}
	_, err := target.WalkHosts(cfg.Context, addresses, cfg.Exclude, cfg.MaxTargets, func(address string) error {
		if len(overridePorts) > 0 {
			for _, port := range overridePorts {
				endpoint, err := target.New(address, port, target.NormalizeScopeID(cfg.ProxyScope))
				if err != nil {
					return err
				}
				if err := emitSaved(endpoint); err != nil {
					return err
				}
			}
			return nil
		}
		for _, endpoint := range byAddress[address] {
			if err := emitSaved(endpoint); err != nil {
				return err
			}
		}
		return nil
	})
	return err
}

// HostGroup contains hosts sharing a key in one routing scope. Unknown keys
// form separate groups for each stored address.
type HostGroup struct {
	Scope       string
	Fingerprint string
	Hosts       []host.Record
}

// GroupHostsByKey groups only the supplied inventory and sorts groups and members.
func GroupHostsByKey(hosts []host.Record) []HostGroup {
	type groupKey struct{ scope, fingerprint, address string }
	grouped := make(map[groupKey][]host.Record)
	for _, host := range hosts {
		key := groupKey{scope: host.ProxyScope, fingerprint: host.Fingerprint}
		if host.Fingerprint == "" {
			key.address = host.Address
		}
		grouped[key] = append(grouped[key], host)
	}
	keys := make([]groupKey, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].scope != keys[j].scope {
			return keys[i].scope < keys[j].scope
		}
		if keys[i].fingerprint != keys[j].fingerprint {
			return keys[i].fingerprint < keys[j].fingerprint
		}
		return keys[i].address < keys[j].address
	})
	groups := make([]HostGroup, 0, len(keys))
	for _, key := range keys {
		store.SortHostsByIdentity(grouped[key])
		groups = append(groups, HostGroup{Scope: key.scope, Fingerprint: key.fingerprint, Hosts: grouped[key]})
	}
	return groups
}

// FilterHosts keeps malformed timestamps, uses an inclusive cutoff,
// and disables age filtering when cutoff is zero.
func FilterHosts(hosts []host.Record, cutoff time.Time, honeypotsOnly bool) []host.Record {
	var filtered []host.Record
	for _, host := range hosts {
		if !cutoff.IsZero() {
			var lastSeen time.Time
			parsedTimestamp := false
			for _, layout := range []string{"2006-01-02 15:04:05", time.RFC3339, "2006-01-02T15:04:05"} {
				if parsed, err := time.Parse(layout, host.SeenLast); err == nil {
					lastSeen = parsed
					parsedTimestamp = true
					break
				}
			}
			if parsedTimestamp && lastSeen.Before(cutoff) {
				continue
			}
		}
		if honeypotsOnly && !host.IsHoneypot {
			continue
		}
		filtered = append(filtered, host)
	}
	return filtered
}

type discoveryStoreUpdate struct {
	cfg              Options
	knownHosts       map[string]host.Record
	seenFingerprints map[string]string
	summary          Summary
	total            int
	updated          int
	added            int
	skipped          int
}

func newDiscoveryStoreUpdate(cfg Options, knownHosts map[string]host.Record) *discoveryStoreUpdate {
	update := &discoveryStoreUpdate{
		cfg:              cfg,
		knownHosts:       knownHosts,
		seenFingerprints: make(map[string]string),
		summary:          Summary{KnownBefore: len(knownHosts), Scans: make(map[remote.ScanStatus]int)},
	}
	for _, host := range knownHosts {
		if host.Fingerprint == "" {
			continue
		}
		key := host.Fingerprint + "|" + host.ProxyScope
		if _, exists := update.seenFingerprints[key]; !exists {
			update.seenFingerprints[key] = host.Address
		}
	}
	return update
}

func (s *Service) updateStoreFromDiscovery(ctx context.Context, cfg Options, scans <-chan remote.ScanResult) (Summary, error) {
	knownHosts, err := s.ds.DB.GetKnownHosts()
	if err != nil {
		return Summary{Scans: make(map[remote.ScanStatus]int)}, err
	}
	update := newDiscoveryStoreUpdate(cfg, knownHosts)
	log.Debug().Int("hosts", len(knownHosts)).Msg("discovered hosts loaded")

	scanned := 0
	scanBatches, err := batch.Group(ctx, scans, batch.DefaultSize, batch.DefaultTimeout)
	if err != nil {
		return Summary{Scans: make(map[remote.ScanStatus]int)}, fmt.Errorf("start scan batching: %w", err)
	}
	for scanBatch := range scanBatches {
		events := make([]Event, 0)
		err := s.ds.DB.WithTx(ctx, func(tx *store.DB) error {
			for _, scan := range scanBatch {
				event, err := update.persistScan(tx, scan)
				if err != nil {
					return err
				}
				if event != nil {
					events = append(events, *event)
				}
			}
			return nil
		})
		if err != nil {
			return update.summary, fmt.Errorf("persist discovery batch: %w", err)
		}
		for _, event := range events {
			if cfg.OnDiscovery != nil {
				cfg.OnDiscovery(event)
			}
		}
		scanned += len(scanBatch)
		if cfg.OnScanProgress != nil {
			cfg.OnScanProgress(scanned, update.summary.Scans[remote.ScanSSH])
		}
	}

	update.summary.Added = update.added
	update.summary.Updated = update.updated
	update.summary.Unchanged = update.total - update.added - update.updated
	update.summary.Skipped = update.skipped
	return update.summary, nil
}

func (update *discoveryStoreUpdate) persistScan(store *store.DB, scan remote.ScanResult) (*Event, error) {
	update.summary.Scans[scan.Status]++
	if scan.Status != remote.ScanSSH {
		update.skipped++
		log.Debug().Err(scan.Err).Str("host", scan.Target.HostPort()).Str("scan", string(scan.Status)).Msg("scan did not find an SSH service")
		return nil, nil
	}
	if scan.IsHoneypot {
		update.summary.Honeypots++
	}

	host := host.Scan{
		Address:     scan.Target.HostPort(),
		ProxyScope:  update.cfg.ProxyScope,
		Version:     scan.Banner,
		Fingerprint: scan.Fingerprint,
		IsHoneypot:  scan.IsHoneypot,
	}
	storedHost, existing := update.knownHosts[host.Address+"|"+host.ProxyScope]
	needsUpdate, err := update.mergeHostState(store, &host, storedHost, existing)
	if err != nil {
		return nil, err
	}
	if update.skipHost(host, existing) {
		return nil, nil
	}
	if !existing || needsUpdate {
		if existing && host.Fingerprint != storedHost.Fingerprint {
			if err := store.ResetHostTests(host); err != nil {
				return nil, fmt.Errorf("reset authentication results for changed host key: %w", err)
			}
		}
		if err := store.AddOrUpdateHost(host); err != nil {
			return nil, fmt.Errorf("save discovered host: %w", err)
		}
	}
	if existing {
		if err := store.SetLastSeen(host); err != nil {
			return nil, fmt.Errorf("save discovered host: %w", err)
		}
	}

	update.total++
	event := Event{
		Address: host.Address, Scope: host.ProxyScope, Banner: host.Version,
		IsHoneypot: host.IsHoneypot,
	}
	switch {
	case !existing:
		event.Status = "added"
		update.added++
		return &event, nil
	case needsUpdate:
		event.Status = "updated"
		update.updated++
		return &event, nil
	default:
		return nil, nil
	}
}

func (update *discoveryStoreUpdate) mergeHostState(store *store.DB, host *host.Scan, storedHost host.Record, existing bool) (bool, error) {
	if !existing {
		return false, nil
	}
	if host.Fingerprint == "" {
		host.Fingerprint = storedHost.Fingerprint
	}
	if host.Version == "" {
		host.Version = storedHost.Version
	}
	needsUpdate := host.Fingerprint != storedHost.Fingerprint || host.Version != storedHost.Version || host.IsHoneypot != storedHost.IsHoneypot
	if err := store.AddHostChanges(*host, storedHost); err != nil {
		return false, fmt.Errorf("record host changes: %w", err)
	}
	return needsUpdate, nil
}

func (update *discoveryStoreUpdate) skipHost(host host.Scan, existing bool) bool {
	if remote.IsSFTPOnly(host.Version) {
		update.skipped++
		log.Debug().Str("host", host.Address).Str("banner", host.Version).Msg("SFTP-only host skipped")
		return true
	}
	if !existing && host.Fingerprint == "" && !host.IsHoneypot {
		update.skipped++
		log.Debug().Str("host", host.Address).Msg("host skipped because SSH host key is unavailable")
		return true
	}
	if existing || host.Fingerprint == "" {
		return false
	}

	key := host.Fingerprint + "|" + host.ProxyScope
	if firstAddress, exists := update.seenFingerprints[key]; exists {
		update.skipped++
		log.Debug().Str("host", host.Address).Str("first_host", firstAddress).Str("proxy_scope", host.ProxyScope).Msg("shared SSH server identity skipped")
		return true
	}
	update.seenFingerprints[key] = host.Address
	return false
}

func (s *Service) Discover(cfg Options) (summary Summary, err error) {
	started := time.Now()
	defer func() {
		summary.DurationMs = time.Since(started).Milliseconds()
	}()
	cfg.ApplyDefaults()

	ctx, cancel := context.WithCancel(cfg.Context)
	defer cancel()
	cfg.Context = ctx

	targets, expansionErrors := streamDiscoveryTargets(cfg)

	// Two-stage pipeline: banner fetch, then host-key fetch.
	portResults := remote.FetchBanners(ctx, cfg.Dialer, cfg.Concurrency*2, targets, cfg.ConnectTimeout, cfg.ReadTimeout)
	keyResults := remote.FetchHostKeys(ctx, cfg.Dialer, cfg.Concurrency, portResults, cfg.SSHTimeout, cfg.HoneypotAuthProbe)

	summary, err = s.updateStoreFromDiscovery(ctx, cfg, keyResults)
	if err != nil {
		return summary, err
	}
	if err := <-expansionErrors; err != nil {
		return summary, fmt.Errorf("failed to expand discovery targets: %w", err)
	}

	return summary, nil
}
