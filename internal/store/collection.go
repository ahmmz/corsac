package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/target"
)

// CollectionSession is one collection operation session.
type CollectionSession struct {
	ID           int64  `db:"id"`
	Address      string `db:"address"`
	ProxyScope   string `db:"proxy_scope"`
	User         string `db:"user"`
	Profile      string `db:"profile"`
	OutputDir    string `db:"output_dir"`
	StartedAt    string `db:"started_at"`
	CompletedAt  string `db:"completed_at"` // NULL = still running
	Status       string `db:"status"`       // 'running', 'completed', 'failed', 'paused'
	TotalItems   int    `db:"total_items"`
	SuccessCount int    `db:"success_count"`
	FailedCount  int    `db:"failed_count"`
	TotalBytes   int64  `db:"total_bytes"`
	Error        string `db:"error"`    // NULL = no error
	Metadata     string `db:"metadata"` // NULL = no metadata, JSON metadata
}

// CollectionItem is one item (file, directory, or command) in a collection session.
type CollectionItem struct {
	ID        int64  `db:"id"`
	SessionID int64  `db:"session_id"`
	Type      string `db:"type"`   // 'file', 'directory', 'command'
	Source    string `db:"source"` // Source path or command
	Status    string `db:"status"` // pending, running, success, failed, skipped, timeout, cancelled
	Error     string `db:"error"`  // NULL = no error
	SizeBytes int64  `db:"size_bytes"`
	CreatedAt string `db:"created_at"`
}

// GetCollectionTargets selects one valid credential per host.
// It prefers root, passwordless sudo, sudo, then regular users.
func (db *DB) GetCollectionTargets(proxyScope string) ([]credential.Access, error) {
	access, err := db.GetValidCredentials(proxyScope)
	if err != nil {
		return nil, err
	}
	return selectCollectionTargets(access), nil
}

func selectCollectionTargets(access []credential.Access) []credential.Access {
	preferred := make(map[string]credential.Access)
	for _, candidate := range access {
		key := candidate.ProxyScope + "\x00" + candidate.Address
		current, ok := preferred[key]
		if !ok || privilegePriority(candidate) > privilegePriority(current) ||
			(privilegePriority(candidate) == privilegePriority(current) && candidate.LastTested > current.LastTested) {
			preferred[key] = candidate
		}
	}
	result := make([]credential.Access, 0, len(preferred))
	for _, candidate := range preferred {
		result = append(result, candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ProxyScope == result[j].ProxyScope {
			return result[i].Address < result[j].Address
		}
		return result[i].ProxyScope < result[j].ProxyScope
	})
	return result
}

func privilegePriority(access credential.Access) int {
	switch {
	case access.IsRoot:
		return 4
	case access.SudoNoPass:
		return 3
	case access.HasSudo:
		return 2
	default:
		return 1
	}
}

// GetPendingCollectionTargets selects one valid credential per host without a collection session.
func (db *DB) GetPendingCollectionTargets(proxyScope string) ([]credential.Access, error) {
	creds := []credential.Access{}
	q := verifiedAccessSelect

	var args []any
	if proxyScope != "" {
		q += ` and hc.proxy_scope = $1`
		args = append(args, proxyScope)
	}
	q += ` and NOT EXISTS (
		select 1 from collection_sessions cs
		where cs.address = hc.address and cs.proxy_scope = hc.proxy_scope
	)`
	q += ` order by last_tested asc`

	err := db.Select(&creds, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query pending collection targets: %w", err)
	}
	return selectCollectionTargets(creds), nil
}

// GetFailedCollectionTargets selects one valid credential per host whose latest collection failed or partially succeeded.
func (db *DB) GetFailedCollectionTargets(proxyScope string) ([]credential.Access, error) {
	creds := []credential.Access{}
	q := verifiedAccessSelect

	var args []any
	if proxyScope != "" {
		q += ` and hc.proxy_scope = $1`
		args = append(args, proxyScope)
	}
	q += ` and EXISTS (
		select 1 from collection_sessions latest
		where latest.id = (
			select candidate.id from collection_sessions candidate
			where candidate.address = hc.address and candidate.proxy_scope = hc.proxy_scope
			order by candidate.id desc limit 1
		)
		and latest.status IN ('failed', 'partial')
	)`
	q += ` order by last_tested asc`

	err := db.Select(&creds, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query failed collection targets: %w", err)
	}
	return selectCollectionTargets(creds), nil
}

func (db *DB) CreateCollectionSession(addr, proxyScope, user, profile string) (int64, error) {
	endpoint, err := target.Parse(addr, proxyScope)
	if err != nil {
		return 0, fmt.Errorf("invalid host identity: %w", err)
	}
	user = strings.TrimSpace(user)
	profile = strings.TrimSpace(profile)
	if user == "" || profile == "" {
		return 0, errors.New("collection session user and profile are required")
	}
	result, err := db.Exec(`
		INSERT INTO collection_sessions (address, proxy_scope, user, profile, started_at, status)
		VALUES (?, ?, ?, ?, datetime('now'), 'running')`,
		endpoint.HostPort(), endpoint.ScopeID, user, profile)

	if err != nil {
		return 0, fmt.Errorf("create collection session: %w", err)
	}

	return result.LastInsertId()
}

func (db *DB) UpdateCollectionSession(sessionID int64, status string, totalItems, successCount, failedCount int, totalBytes int64) error {
	if !validCollectionSessionStatus(status) {
		return fmt.Errorf("collection session status %q is invalid", status)
	}
	if totalItems < 0 || successCount < 0 || failedCount < 0 || totalBytes < 0 {
		return errors.New("collection session counters cannot be negative")
	}
	_, err := db.Exec(`
		UPDATE collection_sessions
		SET status = ?, total_items = ?, success_count = ?, failed_count = ?, total_bytes = ?,
		    completed_at = CASE WHEN ? = 'running' THEN NULL ELSE completed_at END,
		    error = CASE WHEN ? = 'running' THEN NULL ELSE error END
		WHERE id = ?`,
		status, totalItems, successCount, failedCount, totalBytes, status, status, sessionID)

	return wrapErr(err, "update collection session")
}

func (db *DB) CompleteCollectionSession(sessionID int64, status string, errorMsg string) error {
	if status != "completed" && status != "failed" && status != "partial" && status != "cancelled" {
		return fmt.Errorf("terminal collection status %q is invalid", status)
	}
	_, err := db.Exec(`
		UPDATE collection_sessions
		SET status = ?, completed_at = datetime('now'), error = ?
		WHERE id = ?`,
		status, errorMsg, sessionID)

	return wrapErr(err, "complete collection session")
}

func (db *DB) GetCollectionSession(sessionID int64) (*CollectionSession, error) {
	var session CollectionSession
	err := db.Get(&session, `
		SELECT id, address, proxy_scope, user, profile, output_dir, started_at,
		       COALESCE(completed_at, '') AS completed_at,
		       status, total_items, success_count, failed_count, total_bytes,
		       COALESCE(error, '') AS error,
		       COALESCE(metadata, '') AS metadata
		FROM collection_sessions
		WHERE id = ?`, sessionID)

	if err != nil {
		return nil, fmt.Errorf("query collection session: %w", err)
	}

	return &session, nil
}

func (db *DB) ListCollectionSessions(addr, proxyScope string, limit int) ([]CollectionSession, error) {
	var sessions []CollectionSession
	query := `
		SELECT id, address, proxy_scope, user, profile, output_dir, started_at,
		       COALESCE(completed_at, '') as completed_at,
		       status, total_items, success_count, failed_count, total_bytes,
		       COALESCE(error, '') as error,
		       COALESCE(metadata, '') as metadata
		FROM collection_sessions`
	where, args := collectionSessionFilter(addr, proxyScope)
	query += where + " ORDER BY started_at DESC, id DESC"
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}

	err := db.Select(&sessions, query, args...)
	return sessions, wrapErr(err, "query collection sessions")
}

func (db *DB) CountCollectionSessions(addr, proxyScope string) (int, error) {
	where, args := collectionSessionFilter(addr, proxyScope)
	var count int
	err := db.Get(&count, "SELECT COUNT(*) FROM collection_sessions"+where, args...)
	return count, wrapErr(err, "query collection session count")
}

func collectionSessionFilter(addr, proxyScope string) (string, []any) {
	conditions := make([]string, 0, 2)
	args := []any{}
	if addr != "" {
		conditions = append(conditions, "address = ?")
		args = append(args, addr)
	}
	if proxyScope != "" {
		conditions = append(conditions, "proxy_scope = ?")
		args = append(args, target.NormalizeScopeID(proxyScope))
	}
	if len(conditions) > 0 {
		return " WHERE " + strings.Join(conditions, " AND "), args
	}
	return "", args
}

func (db *DB) CreateCollectionItem(sessionID int64, itemType, source string) (int64, error) {
	if itemType != "file" && itemType != "directory" && itemType != "command" {
		return 0, fmt.Errorf("collection item type %q is invalid", itemType)
	}
	source = strings.TrimSpace(source)
	if source == "" {
		return 0, errors.New("collection item source is required")
	}
	var itemID int64
	err := db.Get(&itemID, `
		INSERT INTO collection_items (session_id, type, source, status)
		VALUES (?, ?, ?, 'running')
		ON CONFLICT(session_id, type, source) DO UPDATE SET
			status = 'running', error = NULL, size_bytes = 0, created_at = CURRENT_TIMESTAMP
		RETURNING id`,
		sessionID, itemType, source)

	if err != nil {
		return 0, fmt.Errorf("create collection item: %w", err)
	}
	return itemID, nil
}

func (db *DB) UpdateCollectionItem(itemID int64, status string, sizeBytes int64, errorMsg string) error {
	if !validCollectionItemStatus(status) {
		return fmt.Errorf("collection item status %q is invalid", status)
	}
	if sizeBytes < 0 {
		return errors.New("collection item size cannot be negative")
	}
	_, err := db.Exec(`
		UPDATE collection_items
		SET status = ?, size_bytes = ?, error = ?
		WHERE id = ?`,
		status, sizeBytes, errorMsg, itemID)

	return wrapErr(err, "update collection item")
}

func validCollectionItemStatus(status string) bool {
	switch status {
	case "pending", "running", "success", "failed", "skipped", "timeout", "cancelled":
		return true
	default:
		return false
	}
}

func validCollectionSessionStatus(status string) bool {
	switch status {
	case "running", "completed", "failed", "partial", "paused", "cancelled":
		return true
	default:
		return false
	}
}

func (db *DB) GetCollectionItems(sessionID int64) ([]CollectionItem, error) {
	var items []CollectionItem
	err := db.Select(&items, `
		SELECT id, session_id, type, source, status,
		       COALESCE(error, '') as error,
		       size_bytes, created_at
		FROM collection_items
		WHERE session_id = ?
		ORDER BY created_at ASC`, sessionID)

	return items, wrapErr(err, "query collection items")
}

// GetCollectionSessionCredential uses the session's exact endpoint, scope, and
// user, preserving the first match in the valid-credential query's test order.
func (db *DB) GetCollectionSessionCredential(session CollectionSession) (credential.Access, error) {
	var access credential.Access
	q := verifiedAccessSelect + `
		and hc.address = $1
		and hc.proxy_scope = $2
		and hc.user = $3
		order by hc.last_tested asc
		limit 1`
	err := db.Get(&access, q, session.Address, session.ProxyScope, session.User)
	if errors.Is(err, sql.ErrNoRows) {
		return credential.Access{}, fmt.Errorf("no matching credentials for %s@%s in scope %q", session.User, session.Address, session.ProxyScope)
	}
	if err != nil {
		return credential.Access{}, fmt.Errorf("could not load credentials for collection: %w", err)
	}
	return access, nil
}
