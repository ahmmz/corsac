package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/host"
	"github.com/ahmmz/corsac/internal/target"
)

const verifiedAccessSelect = `select
		hc.address, hc.proxy_scope, hc.user, hc.secret, hc.cred_type, hc.result, hc.last_tested,
		hc.is_root, hc.has_sudo, hc.sudo_nopasswd,
		h.version "host.version", h.address "host.address", h.proxy_scope "host.proxy_scope",
		h.seen_first "host.seen_first", h.seen_last "host.seen_last", h.fingerprint "host.fingerprint",
		h.hostname "host.hostname", h.os_release "host.os_release"
	from
		host_creds hc, hosts h
	where
		h.address = hc.address and h.proxy_scope = hc.proxy_scope
	and result IN ('exec', 'tunnel', 'auth')`

func (db *DB) AddCredential(c credential.Entry) (string, error) {
	if c.CredType == "" {
		c.CredType, c.KeyFingerprint = credential.DetectType(c.Secret.Reveal())
	}

	if c.CredType == "key" && c.KeyFingerprint != "" {
		var existing credential.Entry
		err := db.Get(&existing,
			"SELECT id, user, secret, cred_type, key_fingerprint, source_host, notes FROM credentials WHERE user=$1 AND key_fingerprint=$2",
			c.User, c.KeyFingerprint)

		if err == nil {
			if credentialMetadataEqual(existing, c) {
				return "unchanged", nil
			}
			_, err = db.Exec(
				"UPDATE credentials SET source_host=$1, notes=$2 WHERE id=$3",
				c.SourceHost, c.Notes, existing.ID)
			return "updated", wrapErr(err, "update key metadata")
		} else if !errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("check existing key: %w", err)
		}
		// sql.ErrNoRows: key does not exist, fall through to insert.
	}

	res, err := db.Exec(
		"INSERT OR IGNORE INTO credentials (user, secret, cred_type, key_fingerprint, source_host, notes) VALUES ($1, $2, $3, $4, $5, $6)",
		c.User, c.Secret, c.CredType, c.KeyFingerprint, c.SourceHost, c.Notes)
	if err != nil {
		return "", fmt.Errorf("insert credential: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return "", fmt.Errorf("insert credential: %w", err)
	}
	added := affected == 1

	if added {
		return "added", nil
	}

	var existing credential.Entry
	if err := db.Get(&existing,
		"SELECT id, user, secret, cred_type, key_fingerprint, source_host, notes FROM credentials WHERE user=$1 AND secret=$2",
		c.User, c.Secret); err != nil {
		return "", fmt.Errorf("query existing credential: %w", err)
	}
	if credentialMetadataEqual(existing, c) {
		return "unchanged", nil
	}

	_, err = db.Exec(
		"UPDATE credentials SET cred_type=$1, key_fingerprint=$2, source_host=$3, notes=$4 WHERE user=$5 AND secret=$6",
		c.CredType, c.KeyFingerprint, c.SourceHost, c.Notes, c.User, c.Secret)

	return "updated", wrapErr(err, "update credential metadata")
}

func credentialMetadataEqual(existing, candidate credential.Entry) bool {
	return existing.CredType == candidate.CredType &&
		existing.KeyFingerprint == candidate.KeyFingerprint &&
		existing.SourceHost == candidate.SourceHost &&
		existing.Notes == candidate.Notes
}

func (db *DB) ResetHostTests(h host.Scan) error {
	endpoint, err := target.Parse(h.Address, h.ProxyScope)
	if err != nil {
		return fmt.Errorf("invalid host identity: %w", err)
	}
	_, err = db.Exec("UPDATE host_creds SET last_tested=0, result='', next_retry_at=0, attempt_count=0 WHERE address=? AND proxy_scope=?", endpoint.HostPort(), endpoint.ScopeID)
	return err
}

func (db *DB) GetAllCredentials() ([]credential.Entry, error) {
	credentials := []credential.Entry{}
	err := db.Select(&credentials, "SELECT id, user, secret, cred_type, key_fingerprint, source_host, notes from credentials")
	return credentials, wrapErr(err, "query credentials")
}

func (db *DB) GetCredentialByID(id int64) (credential.Entry, error) {
	var cred credential.Entry
	err := db.Get(&cred, "SELECT id, user, secret, cred_type, key_fingerprint, source_host, notes FROM credentials WHERE id=$1", id)
	return cred, wrapErr(err, "query credential")
}

func (db *DB) SearchCredentials(user, credType, sourceHost, searchQuery string) ([]credential.Entry, error) {
	query := "SELECT id, user, secret, cred_type, key_fingerprint, source_host, notes FROM credentials WHERE 1=1"
	var args []any
	argIdx := 1

	if user != "" {
		query += fmt.Sprintf(" AND user = $%d", argIdx)
		args = append(args, user)
		argIdx++
	}
	if credType != "" {
		query += fmt.Sprintf(" AND cred_type = $%d", argIdx)
		args = append(args, credType)
		argIdx++
	}
	if sourceHost != "" {
		query += fmt.Sprintf(" AND source_host = $%d", argIdx)
		args = append(args, sourceHost)
		argIdx++
	}
	if searchQuery != "" {
		query += fmt.Sprintf(" AND (user LIKE $%d OR notes LIKE $%d OR key_fingerprint LIKE $%d)", argIdx, argIdx+1, argIdx+2)
		likeTerm := "%" + searchQuery + "%"
		args = append(args, likeTerm, likeTerm, likeTerm)
	}

	credentials := []credential.Entry{}
	err := db.Select(&credentials, query, args...)
	return credentials, wrapErr(err, "search credentials")
}

func (db *DB) InitHostCredentials(sprayAll bool, proxyScope string, credFilters []credential.Entry) (int, error) {
	if db.executor == nil {
		var queued int
		err := db.Atomic(context.Background(), func(tx *DB) error {
			var err error
			queued, err = tx.InitHostCredentials(sprayAll, proxyScope, credFilters)
			return err
		})
		return queued, err
	}

	query := `
		INSERT OR IGNORE INTO host_creds (address, proxy_scope, user, secret, cred_type, last_tested, result)
		SELECT hosts.address, hosts.proxy_scope, credentials.user, credentials.secret, credentials.cred_type, 0, ''
		FROM hosts CROSS JOIN credentials
		WHERE hosts.proxy_scope = ?
	`
	args := []any{proxyScope}

	if len(credFilters) > 0 {
		var credConditions []string
		for _, cred := range credFilters {
			credConditions = append(credConditions, "(credentials.user = ? AND credentials.secret = ?)")
			args = append(args, cred.User, cred.Secret)
		}
		query += " AND (" + strings.Join(credConditions, " OR ") + ")"
	}

	if !sprayAll {
		query += ` AND NOT EXISTS (
			SELECT 1 FROM host_creds existing
			WHERE existing.address = hosts.address
			  AND existing.proxy_scope = hosts.proxy_scope
			  AND (existing.is_root = 1 OR existing.has_sudo = 1)
		)`
	}

	res, err := db.Exec(query, args...)
	if err != nil {
		return 0, fmt.Errorf("queue credential tests: %w", err)
	}

	rows, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count queued credential tests: %w", err)
	}

	if rows > 0 {
		syncQuery := `
			UPDATE host_creds
			SET
				result = sub.result,
				last_tested = sub.last_tested,
				is_root = sub.is_root,
				has_sudo = sub.has_sudo,
				sudo_nopasswd = sub.sudo_nopasswd
			FROM (
				SELECT h2.proxy_scope, h2.fingerprint, hc2.user, hc2.secret, hc2.result, MAX(hc2.last_tested) as last_tested, hc2.is_root, hc2.has_sudo, hc2.sudo_nopasswd
				FROM host_creds hc2
				JOIN hosts h2 ON hc2.address = h2.address AND hc2.proxy_scope = h2.proxy_scope
				WHERE hc2.result != '' AND h2.fingerprint != ''
				GROUP BY h2.proxy_scope, h2.fingerprint, hc2.user, hc2.secret
			) AS sub
			WHERE host_creds.result = ''
			  AND host_creds.user = sub.user
			  AND host_creds.secret = sub.secret
			  AND host_creds.proxy_scope = sub.proxy_scope
			  AND EXISTS (
				  SELECT 1 FROM hosts h WHERE h.address = host_creds.address AND h.proxy_scope = host_creds.proxy_scope AND h.fingerprint = sub.fingerprint
			  )
		`
		_, err = db.Exec(syncQuery)
		if err != nil {
			return 0, fmt.Errorf("copy results from hosts with the same key: %w", err)
		}
	}

	return int(rows), nil
}

func buildQueueFilter(now int64, sprayHoneypots, sprayAll bool, proxyScope string, credFilters []credential.Entry) (string, []any) {
	where := ` from host_creds, hosts
		where hosts.address = host_creds.address and hosts.proxy_scope = host_creds.proxy_scope and
		COALESCE(next_retry_at, 0) <= ? and
		result = '' and host_creds.proxy_scope = ?`
	args := []any{now, proxyScope}

	if len(credFilters) > 0 {
		credConditions := make([]string, 0, len(credFilters))
		for _, cred := range credFilters {
			credConditions = append(credConditions, "(host_creds.user = ? AND host_creds.secret = ?)")
			args = append(args, cred.User, cred.Secret)
		}
		where += " and (" + strings.Join(credConditions, " or ") + ")"
	}

	if !sprayHoneypots {
		where += " and hosts.is_honeypot = 0 and hosts.fingerprint != ''"
	} else {
		where += " and (hosts.fingerprint != '' or hosts.is_honeypot = 1)"
	}

	// Skip a host once it has a root or sudo login. On other hosts, keep serving
	// pending credentials unless sprayAll removes the skip.
	if !sprayAll {
		where += ` and hosts.address NOT IN (
			SELECT DISTINCT address FROM host_creds WHERE (is_root = 1 OR has_sudo = 1) AND proxy_scope = ?
		)`
		args = append(args, proxyScope)
	}
	return where, args
}

func (db *DB) GetQueue(sprayHoneypots bool, sprayAll bool, proxyScope string, credFilters []credential.Entry) ([]credential.Queued, error) {
	where, args := buildQueueFilter(db.retryPolicy.now().Unix(), sprayHoneypots, sprayAll, proxyScope, credFilters)
	baseQuery := `select host_creds.*, hosts.fingerprint AS host_fingerprint` + where + ` order by
		CASE
			WHEN host_creds.user = 'root' AND host_creds.cred_type = 'password' THEN 1
			WHEN host_creds.user = 'root' AND host_creds.cred_type = 'key' THEN 2
			WHEN host_creds.user IN ('admin', 'administrator', 'sysadmin') AND host_creds.cred_type = 'password' THEN 3
			WHEN host_creds.user IN ('admin', 'administrator', 'sysadmin') AND host_creds.cred_type = 'key' THEN 4
			WHEN host_creds.cred_type = 'password' THEN 5
			ELSE 6
		END,
		host_creds.user ASC,
		last_tested ASC`

	credentials := []credential.Queued{}
	err := db.Select(&credentials, baseQuery, args...)
	if err != nil {
		return credentials, fmt.Errorf("query test queue: %w", err)
	}
	return credentials, nil
}

func (db *DB) GetQueueSize(sprayHoneypots bool, sprayAll bool, proxyScope string, credFilters []credential.Entry) (int, error) {
	where, args := buildQueueFilter(db.retryPolicy.now().Unix(), sprayHoneypots, sprayAll, proxyScope, credFilters)
	var cnt int
	err := db.Get(&cnt, "select count(*)"+where, args...)
	return cnt, wrapErr(err, "count test queue")
}

func (db *DB) GetRetestQueue(proxyScope string) ([]credential.Queued, error) {
	baseQuery := `select host_creds.*, hosts.fingerprint AS host_fingerprint
		from host_creds join hosts
		on hosts.address = host_creds.address and hosts.proxy_scope = host_creds.proxy_scope
		where result IN ('exec', 'tunnel', 'auth') and host_creds.proxy_scope=?
		and COALESCE(next_retry_at, 0) <= ?
		order by last_tested ASC`
	args := []any{proxyScope, db.retryPolicy.now().Unix()}

	credentials := []credential.Queued{}
	err := db.Select(&credentials, baseQuery, args...)
	if err != nil {
		return credentials, fmt.Errorf("query retest queue: %w", err)
	}
	return credentials, nil
}

type attemptOutcome interface {
	Addr() string
	ProxyScope() string
	Credential() credential.Entry
	Status() credential.AttemptStatus
	Access() (string, credential.Privilege, bool)
	Error() error
}

func (db *DB) UpdateAttemptResult(result attemptOutcome) error {
	if db.executor == nil {
		return db.Atomic(context.Background(), func(tx *DB) error {
			return tx.UpdateAttemptResult(result)
		})
	}
	endpoint, err := target.Parse(result.Addr(), result.ProxyScope())
	if err != nil {
		return fmt.Errorf("invalid host identity: %w", err)
	}
	entry := result.Credential()
	status := result.Status()
	if status == credential.AttemptCancelled {
		// Cancellation must not touch attempt history, retry deadline, or result.
		_, err := db.Exec(`INSERT INTO host_creds
			(address, proxy_scope, user, secret, cred_type, last_tested, result)
			VALUES (?, ?, ?, ?, ?, 0, '')
			ON CONFLICT(address, proxy_scope, user, secret) DO UPDATE SET
				cred_type = excluded.cred_type`,
			endpoint.HostPort(), endpoint.ScopeID, entry.User, entry.Secret, entry.CredType)
		return wrapErr(err, "preserve cancelled attempt")
	}
	if status == credential.AttemptTrustError {
		_, err := db.Exec(`INSERT INTO host_creds
			(address, proxy_scope, user, secret, cred_type, last_tested, result, next_retry_at, attempt_count)
			VALUES (?, ?, ?, ?, ?, datetime('now'), 'trust_failed', 0, 0)
			ON CONFLICT(address, proxy_scope, user, secret) DO UPDATE SET
				cred_type = excluded.cred_type,
				last_tested = excluded.last_tested,
				result = excluded.result,
				next_retry_at = 0,
				attempt_count = 0`,
			endpoint.HostPort(), endpoint.ScopeID, entry.User, entry.Secret, entry.CredType)
		return wrapErr(err, "save host-key trust failure")
	}
	if status == credential.AttemptRetryableError || status == credential.AttemptUntested {
		var current struct {
			AttemptCount int `db:"attempt_count"`
		}
		err := db.Get(&current, `SELECT attempt_count FROM host_creds
			WHERE address=? AND proxy_scope=? AND user=? AND secret=?`,
			endpoint.HostPort(), endpoint.ScopeID, entry.User, entry.Secret)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read retry state: %w", err)
		}

		attemptCount := current.AttemptCount
		if status == credential.AttemptRetryableError {
			attemptCount++
		}
		nextRetryAt := db.retryPolicy.NextRetryUnix(attemptCount)
		lastTested := int64(0)
		if status == credential.AttemptRetryableError {
			lastTested = db.retryPolicy.now().Unix()
		}
		_, err = db.Exec(`INSERT INTO host_creds
			(address, proxy_scope, user, secret, cred_type, last_tested, result, next_retry_at, attempt_count)
			VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)
			ON CONFLICT(address, proxy_scope, user, secret) DO UPDATE SET
				cred_type = excluded.cred_type,
				last_tested = CASE WHEN excluded.last_tested > 0 THEN excluded.last_tested ELSE host_creds.last_tested END,
				next_retry_at = max(host_creds.next_retry_at, excluded.next_retry_at),
				attempt_count = max(host_creds.attempt_count, excluded.attempt_count)`,
			endpoint.HostPort(), endpoint.ScopeID, entry.User, entry.Secret, entry.CredType,
			lastTested, nextRetryAt, attemptCount)
		return wrapErr(err, "schedule retryable attempt")
	}

	level, priv, ok := result.Access()
	if !ok || level == "" {
		level = "failed"
	}
	_, err = db.Exec(`INSERT INTO host_creds
		(address, proxy_scope, user, secret, cred_type, last_tested, result, is_root, has_sudo, sudo_nopasswd, next_retry_at, attempt_count)
		VALUES (?, ?, ?, ?, ?, datetime('now'), ?, ?, ?, ?, 0, 0)
		ON CONFLICT(address, proxy_scope, user, secret) DO UPDATE SET
			cred_type = excluded.cred_type,
			last_tested = excluded.last_tested,
			result = excluded.result,
			is_root = excluded.is_root,
			has_sudo = excluded.has_sudo,
			sudo_nopasswd = excluded.sudo_nopasswd,
			next_retry_at = 0,
			attempt_count = 0`,
		endpoint.HostPort(), endpoint.ScopeID, entry.User, entry.Secret, entry.CredType,
		level, priv.IsRoot, priv.HasSudo, priv.SudoNoPass)
	if err != nil {
		return fmt.Errorf("save attempt result: %w", err)
	}

	// Sync to other addresses with the same fingerprint in this scope.
	var fingerprint string
	err = db.Get(&fingerprint, "SELECT fingerprint FROM hosts WHERE address=? AND proxy_scope=?", endpoint.HostPort(), endpoint.ScopeID)
	if err == nil && fingerprint != "" {
		_, err = db.Exec(`UPDATE host_creds SET last_tested=datetime('now'), result=$1,
			is_root=$2, has_sudo=$3, sudo_nopasswd=$4, next_retry_at=0, attempt_count=0
			WHERE user=$5 AND secret=$6 AND EXISTS (
				SELECT 1 FROM hosts h WHERE h.address = host_creds.address AND h.proxy_scope = host_creds.proxy_scope AND h.fingerprint = $7 AND h.proxy_scope = $8
			)`,
			level, priv.IsRoot, priv.HasSudo, priv.SudoNoPass,
			entry.User, entry.Secret, fingerprint, endpoint.ScopeID)
		if err != nil {
			return fmt.Errorf("copy result to hosts with the same key: %w", err)
		}
	}

	if result.Error() == nil {
		if fingerprint != "" {
			_, err = db.Exec(
				"UPDATE hosts SET seen_last=datetime('now') WHERE fingerprint=$1 AND proxy_scope=$2",
				fingerprint, endpoint.ScopeID)
		} else {
			_, err = db.Exec(
				"UPDATE hosts SET seen_last=datetime('now') WHERE address=$1 AND proxy_scope=$2",
				endpoint.HostPort(), endpoint.ScopeID)
		}
		if err != nil {
			return fmt.Errorf("update host last-seen time: %w", err)
		}
	}
	return nil
}

// GetValidCredentials returns credentials validated for hosts in the given scope.
func (db *DB) GetValidCredentials(proxyScope string) ([]credential.Access, error) {
	creds := []credential.Access{}
	q := verifiedAccessSelect

	var args []any
	if proxyScope != "" {
		q += ` and hc.proxy_scope = $1`
		args = append(args, proxyScope)
	}
	q += ` order by last_tested asc`

	err := db.Select(&creds, q, args...)
	return creds, wrapErr(err, "query valid credentials")
}

// GetValidCredential returns the credential validated for the given host and
// user. Accepts IP-only (any port), IP:port (exact), or hostname.
func (db *DB) GetValidCredential(address, proxyScope, user string) (*credential.Access, error) {
	var access credential.Access

	exactAddress, searchPattern := target.EndpointLookupPattern(address)

	q := verifiedAccessSelect + `
		and (hc.address = $1 OR hc.address LIKE $2 ESCAPE '\')
		and hc.user = $3`

	args := []any{exactAddress, searchPattern, user}
	if proxyScope != "" {
		q += ` and hc.proxy_scope = $4`
		args = append(args, proxyScope)
	}

	err := db.Get(&access, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query valid credential: %w", err)
	}
	return &access, nil
}

// GetHighestPrivilegeCredential returns a valid credential and its host details,
// preferring root > sudo_nopasswd > sudo > regular user, then most recently
// tested on ties. Accepts IP-only (any port), IP:port (exact), or hostname.
func (db *DB) GetHighestPrivilegeCredential(address, proxyScope string) (*credential.Access, error) {
	var access credential.Access

	exactAddress, searchPattern := target.EndpointLookupPattern(address)

	q := verifiedAccessSelect + `
		and (hc.address = $1 OR hc.address LIKE $2 ESCAPE '\')`

	args := []any{exactAddress, searchPattern}
	if proxyScope != "" {
		q += ` and hc.proxy_scope = $3`
		args = append(args, proxyScope)
	}

	q += `
		order by
			hc.is_root desc,
			hc.sudo_nopasswd desc,
			hc.has_sudo desc,
			hc.last_tested desc
		limit 1`

	err := db.Get(&access, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query valid credential: %w", err)
	}
	return &access, nil
}

// DeleteSelectedCredentials deletes only the previewed IDs and their access records.
func (db *DB) DeleteSelectedCredentials(ctx context.Context, credentials []credential.Entry) (int64, error) {
	if ctx == nil {
		return 0, fmt.Errorf("deletion context is nil")
	}
	var count int64
	err := db.Atomic(ctx, func(tx *DB) error {
		for _, cred := range credentials {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := tx.Exec("DELETE FROM host_creds WHERE (user, secret) IN (SELECT user, secret FROM credentials WHERE id = ?)", cred.ID); err != nil {
				return err
			}
			result, err := tx.Exec("DELETE FROM credentials WHERE id = ?", cred.ID)
			if err != nil {
				return fmt.Errorf("delete credential %d: %w", cred.ID, err)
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

// AmbiguousCredentialScopeError means several remote scopes contain the target.
// Callers must choose a scope explicitly, with local scope preferred when present.
type AmbiguousCredentialScopeError struct {
	Address string
	Scopes  []string
}

func (e *AmbiguousCredentialScopeError) Error() string {
	return fmt.Sprintf("target %s exists in multiple proxy scopes: %s", e.Address, strings.Join(e.Scopes, ", "))
}

// ResolveCredential selects an explicit account or the highest privilege account.
// Host scope discovery includes hosts without validated credentials.
func (db *DB) ResolveCredential(address, user, requestedScope string) (*credential.Access, error) {
	scope := requestedScope
	if requestedScope == "" {
		scopes, err := db.GetHostScopes(address)
		if err != nil {
			return nil, fmt.Errorf("could not look up proxy scopes for %s: %w", address, err)
		}
		if len(scopes) > 1 {
			for _, candidate := range scopes {
				if candidate == "local" {
					scope = "local"
					break
				}
			}
			if scope == "" {
				return nil, &AmbiguousCredentialScopeError{Address: address, Scopes: scopes}
			}
		}
	}

	var access *credential.Access
	var err error
	identity := address
	if user == "" {
		access, err = db.GetHighestPrivilegeCredential(address, scope)
	} else {
		identity = user + "@" + address
		access, err = db.GetValidCredential(address, scope, user)
	}
	if err != nil {
		return nil, fmt.Errorf("could not look up credentials for %s: %w", identity, err)
	}
	return access, nil
}

// SelectCredentialsForDeletion returns the union of matching credentials, deduplicated by ID.
// The returned IDs form a snapshot for DeleteSelectedCredentials after approval.
func (db *DB) SelectCredentialsForDeletion(id int64, user, sourceHost string, all bool) ([]credential.Entry, error) {
	if all {
		return db.GetAllCredentials()
	}

	seen := make(map[int64]bool)
	var selected []credential.Entry
	add := func(creds []credential.Entry) {
		for _, c := range creds {
			if !seen[c.ID] {
				seen[c.ID] = true
				selected = append(selected, c)
			}
		}
	}

	if id != 0 {
		cred, err := db.GetCredentialByID(id)
		if err != nil {
			return nil, fmt.Errorf("could not look up credential %d: %w", id, err)
		}
		add([]credential.Entry{cred})
	}
	if user != "" {
		creds, err := db.SearchCredentials(user, "", "", "")
		if err != nil {
			return nil, fmt.Errorf("could not look up credentials for user %s: %w", user, err)
		}
		add(creds)
	}
	if sourceHost != "" {
		creds, err := db.SearchCredentials("", "", sourceHost, "")
		if err != nil {
			return nil, fmt.Errorf("could not look up credentials from source %s: %w", sourceHost, err)
		}
		add(creds)
	}
	return selected, nil
}
