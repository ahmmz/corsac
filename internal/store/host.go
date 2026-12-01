package store

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/target"
)

// GetKnownHosts returns every stored host keyed by "address|proxy_scope", so a
// host in one routing scope never collides with the same address in another.
func (db *DB) GetKnownHosts() (map[string]host.Record, error) {
	hostList := []host.Record{}
	hosts := make(map[string]host.Record)

	err := db.Select(&hostList, `SELECT address, proxy_scope, COALESCE(version, '') AS version,
		COALESCE(fingerprint, '') AS fingerprint, COALESCE(hostname, '') AS hostname,
		COALESCE(os_release, '') AS os_release, COALESCE(seen_first, '') AS seen_first,
		COALESCE(seen_last, '') AS seen_last, COALESCE(is_honeypot, 0) AS is_honeypot,
		COALESCE(discovery_sources, '') AS discovery_sources FROM hosts`)
	if err != nil {
		return hosts, fmt.Errorf("query known hosts: %w", err)
	}
	for _, h := range hostList {
		key := h.Address + "|" + h.ProxyScope
		hosts[key] = h
	}
	return hosts, nil
}

func (db *DB) AddOrUpdateHost(h host.Scan) error {
	endpoint, err := target.Parse(h.Address, h.ProxyScope)
	if err != nil {
		return fmt.Errorf("invalid host identity: %w", err)
	}
	h.Address = endpoint.HostPort()
	h.ProxyScope = endpoint.ScopeID
	_, err = db.Exec(
		`INSERT INTO hosts (address, proxy_scope, version, fingerprint, is_honeypot, seen_first, seen_last)
		 VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now'))
		 ON CONFLICT(address, proxy_scope) DO UPDATE SET
			version = excluded.version,
			fingerprint = excluded.fingerprint,
			is_honeypot = excluded.is_honeypot,
			seen_last = datetime('now')`,
		h.Address, h.ProxyScope, h.Version, h.Fingerprint, h.IsHoneypot)
	return wrapErr(err, "save host")
}

func (db *DB) UpdateHostIdentity(address, proxyScope, hostname, osRelease string) error {
	endpoint, err := target.Parse(address, proxyScope)
	if err != nil {
		return fmt.Errorf("invalid host identity: %w", err)
	}
	_, err = db.Exec(
		`UPDATE hosts SET hostname=?, os_release=? WHERE address=? AND proxy_scope=?`,
		hostname, osRelease, endpoint.HostPort(), endpoint.ScopeID)
	return wrapErr(err, "update host identity")
}

// SetLastSeen refreshes the seen_last timestamp for a host in its routing
// scope, without changing any identity field.
func (db *DB) SetLastSeen(h host.Scan) error {
	_, err := db.Exec(
		"UPDATE hosts SET seen_last=datetime('now') WHERE address=$1 AND proxy_scope=$2",
		h.Address, h.ProxyScope)
	return wrapErr(err, "update host last-seen time")
}

// addHostChange records one change to a host's identity in the host_changes
// audit log, scoped to the host's routing scope.
func (db *DB) addHostChange(h host.Scan, changeType, previousValue, currentValue string) error {
	q := `INSERT INTO host_changes (time, address, proxy_scope, type, old, new) VALUES
			(datetime('now'), $1, $2, $3, $4, $5)`
	_, err := db.Exec(q, h.Address, h.ProxyScope, changeType, previousValue, currentValue)
	return wrapErr(err, "record host change")
}

// AddHostChanges records a host_changes entry for each identity field that
// differs between the stored host and the freshly scanned host. It tracks the
// host key fingerprint and the SSH banner (stored as version).
func (db *DB) AddHostChanges(discovered host.Scan, stored host.Record) error {
	if stored.Fingerprint != discovered.Fingerprint {
		if err := db.addHostChange(discovered, "fingerprint", stored.Fingerprint, discovered.Fingerprint); err != nil {
			return err
		}
	}
	if stored.Version != discovered.Version {
		if err := db.addHostChange(discovered, "version", stored.Version, discovered.Version); err != nil {
			return err
		}
	}
	return nil
}

func (db *DB) GetHosts() ([]host.Record, error) {
	var hosts []host.Record
	err := db.Select(&hosts, "SELECT address, proxy_scope, version, fingerprint, hostname, os_release, seen_first, seen_last, is_honeypot, discovery_sources FROM hosts")
	return hosts, wrapErr(err, "query hosts")
}

// GetDiscoveryTargets returns every saved endpoint in exactly one routing scope,
// including rows without a discovered key or honeypot marker.
func (db *DB) GetDiscoveryTargets(scope string) ([]target.Endpoint, error) {
	var hosts []struct {
		Address    string `db:"address"`
		ProxyScope string `db:"proxy_scope"`
	}
	err := db.Select(&hosts, "SELECT address, proxy_scope FROM hosts WHERE proxy_scope = ? ORDER BY address", target.NormalizeScopeID(scope))
	if err != nil {
		return nil, fmt.Errorf("query discovery targets: %w", err)
	}
	targets := make([]target.Endpoint, 0, len(hosts))
	for _, h := range hosts {
		endpoint, err := target.Parse(h.Address, h.ProxyScope)
		if err != nil {
			return nil, fmt.Errorf("query discovery targets: %w", err)
		}
		targets = append(targets, endpoint)
	}
	return targets, nil
}

// GetHostScopes returns all proxy scopes where the given address exists.
func (db *DB) GetHostScopes(address string) ([]string, error) {
	exactAddress, searchPattern := target.EndpointLookupPattern(address)
	var scopes []string
	err := db.Select(&scopes, `SELECT DISTINCT proxy_scope FROM hosts
		WHERE address = $1 OR address LIKE $2 ESCAPE '\'`, exactAddress, searchPattern)
	return scopes, err
}

// GetDiscoveredHosts returns scannable hosts in the scope.
func (db *DB) GetDiscoveredHosts(proxyScope string) ([]host.Record, error) {
	return db.SearchDiscoveredHosts("", proxyScope)
}

// SearchDiscoveredHosts returns scannable hosts matching the search pattern.
func (db *DB) SearchDiscoveredHosts(search string, proxyScope string) ([]host.Record, error) {
	hostList := []host.Record{}
	query := `SELECT * FROM hosts WHERE (fingerprint != '' OR is_honeypot = 1)`
	var args []any

	if proxyScope != "" {
		query += " AND proxy_scope = ?"
		args = append(args, proxyScope)
	}

	if search != "" {
		query += " AND (address LIKE ? OR version LIKE ? OR fingerprint LIKE ? OR proxy_scope LIKE ?)"
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern, pattern, pattern)
	}
	query += " ORDER BY proxy_scope, address"

	err := db.Select(&hostList, query, args...)
	return hostList, wrapErr(err, "search discovered hosts")
}

// FindHostsByAddress includes every port for a bare host, including unscanned hosts.
func (db *DB) FindHostsByAddress(address, scope string) ([]host.Record, error) {
	exact, pattern := target.EndpointLookupPattern(address)
	return db.findHosts(`(address = ? OR address LIKE ? ESCAPE '\')`, []any{exact, pattern}, scope)
}

// FindHostsByBanner selects case-insensitive substrings using SQL LIKE.
func (db *DB) FindHostsByBanner(banner, scope string) ([]host.Record, error) {
	return db.findHosts("version LIKE ?", []any{"%" + banner + "%"}, scope)
}

func (db *DB) findHosts(predicate string, args []any, scope string) ([]host.Record, error) {
	query := "SELECT * FROM hosts WHERE " + predicate
	if scope != "" {
		query += " AND proxy_scope = ?"
		args = append(args, target.NormalizeScopeID(scope))
	}
	query += " ORDER BY proxy_scope, address"
	hosts := []host.Record{}
	err := db.Select(&hosts, query, args...)
	return hosts, err
}

// HostDeletionScopeError reports a selector that spans multiple routing scopes.
type HostDeletionScopeError struct {
	Address string
	Scopes  []string
}

func (e *HostDeletionScopeError) Error() string {
	return fmt.Sprintf("host %s exists in multiple scopes: %s", e.Address, strings.Join(e.Scopes, ", "))
}

// ResolveHostDeletion returns the complete preview snapshot. Deletion must use
// these identities rather than querying the selectors again after approval.
func (db *DB) ResolveHostDeletion(addresses []string, banner, scope string, all bool) ([]host.Record, error) {
	if all {
		return db.GetHosts()
	}
	type identity struct{ address, scope string }
	selected := make(map[identity]host.Record)
	add := func(hosts []host.Record) {
		for _, h := range hosts {
			selected[identity{h.Address, h.ProxyScope}] = h
		}
	}
	for _, address := range addresses {
		hosts, err := db.FindHostsByAddress(address, scope)
		if err != nil {
			return nil, fmt.Errorf("find host %s: %w", address, err)
		}
		if scope == "" {
			scopes := make(map[string]bool)
			for _, h := range hosts {
				scopes[h.ProxyScope] = true
			}
			if len(scopes) > 1 {
				names := make([]string, 0, len(scopes))
				for name := range scopes {
					names = append(names, name)
				}
				sort.Strings(names)
				return nil, &HostDeletionScopeError{Address: address, Scopes: names}
			}
		}
		add(hosts)
	}
	if banner != "" {
		hosts, err := db.FindHostsByBanner(banner, scope)
		if err != nil {
			return nil, fmt.Errorf("find hosts matching banner %q: %w", banner, err)
		}
		add(hosts)
	}
	hosts := make([]host.Record, 0, len(selected))
	for _, h := range selected {
		hosts = append(hosts, h)
	}
	SortHostsByIdentity(hosts)
	return hosts, nil
}

// DeleteSelectedHosts deletes only the previewed identities in one transaction.
func (db *DB) DeleteSelectedHosts(ctx context.Context, hosts []host.Record) (int64, error) {
	if ctx == nil {
		return 0, fmt.Errorf("deletion context is nil")
	}
	var count int64
	err := db.Atomic(ctx, func(tx *DB) error {
		for _, h := range hosts {
			if err := ctx.Err(); err != nil {
				return err
			}
			result, err := tx.Exec("DELETE FROM hosts WHERE address = ? AND proxy_scope = ?", h.Address, h.ProxyScope)
			if err != nil {
				return fmt.Errorf("delete host %s in scope %s: %w", h.Address, h.ProxyScope, err)
			}
			deleted, err := result.RowsAffected()
			if err != nil {
				return err
			}
			count += deleted
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// SortHostsByIdentity orders hosts by proxy scope, then address, so a listing is
// stable and groups a scope's hosts together.
func SortHostsByIdentity(hosts []host.Record) {
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].ProxyScope != hosts[j].ProxyScope {
			return hosts[i].ProxyScope < hosts[j].ProxyScope
		}
		return hosts[i].Address < hosts[j].Address
	})
}
