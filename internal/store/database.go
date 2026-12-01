// Package store persists inventory and workflow state in SQLite.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
	address character varying,
	proxy_scope character varying DEFAULT 'local',
	version character varying,
	fingerprint character varying DEFAULT '',
	hostname character varying DEFAULT '',
	os_release character varying DEFAULT '',
	seen_first REAL,
	seen_last REAL,
	is_honeypot BOOLEAN DEFAULT 0,
	discovery_sources character varying DEFAULT '',

	PRIMARY KEY (address, proxy_scope)
);

CREATE TABLE IF NOT EXISTS credentials (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user character varying,
	secret character varying,
	cred_type character varying DEFAULT 'password',
	key_fingerprint character varying,
	source_host character varying DEFAULT '',
	notes character varying DEFAULT '',

	UNIQUE (user, secret)
);

CREATE TABLE IF NOT EXISTS host_creds (
	address character varying,
	proxy_scope character varying DEFAULT 'local',
	user character varying,
	secret character varying,
	cred_type character varying DEFAULT 'password',
	last_tested REAL,
	result character varying,
	is_root BOOLEAN DEFAULT 0,
	has_sudo BOOLEAN DEFAULT 0,
	sudo_nopasswd BOOLEAN DEFAULT 0,

	PRIMARY KEY (address, proxy_scope, user, secret)
);

CREATE TABLE IF NOT EXISTS host_changes (
	time REAL,
	address character varying,
	proxy_scope character varying DEFAULT 'local',
	type character varying,
	old character varying,
	new character varying
);

-- Collection sessions tracking
CREATE TABLE IF NOT EXISTS collection_sessions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	address TEXT NOT NULL,
	proxy_scope TEXT DEFAULT 'local',
	user TEXT NOT NULL,
	profile TEXT NOT NULL,
	started_at DATETIME NOT NULL,
	completed_at DATETIME,
	status TEXT NOT NULL,
	total_items INTEGER DEFAULT 0,
	success_count INTEGER DEFAULT 0,
	failed_count INTEGER DEFAULT 0,
	total_bytes INTEGER DEFAULT 0,
	error TEXT,
	metadata TEXT,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_collection_sessions_address ON collection_sessions(address, proxy_scope);
CREATE INDEX IF NOT EXISTS idx_collection_sessions_status ON collection_sessions(status);
CREATE INDEX IF NOT EXISTS idx_collection_sessions_started ON collection_sessions(started_at);

-- Individual collection items (files, commands)
CREATE TABLE IF NOT EXISTS collection_items (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id INTEGER NOT NULL,
	type TEXT NOT NULL,
	source TEXT NOT NULL,
	status TEXT NOT NULL,
	error TEXT,
	size_bytes INTEGER DEFAULT 0,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
	FOREIGN KEY(session_id) REFERENCES collection_sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_collection_items_session ON collection_items(session_id);
CREATE INDEX IF NOT EXISTS idx_collection_items_type ON collection_items(type);
CREATE INDEX IF NOT EXISTS idx_collection_items_status ON collection_items(status);

CREATE INDEX IF NOT EXISTS idx_credentials_key_fingerprint ON credentials(user, key_fingerprint) WHERE key_fingerprint IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_host_creds_verified ON host_creds(result) WHERE result IN ('exec', 'tunnel', 'auth');
CREATE INDEX IF NOT EXISTS idx_credentials_type ON credentials(cred_type);
CREATE INDEX IF NOT EXISTS idx_host_creds_type ON host_creds(cred_type);
`

type DB struct {
	conn        *sqlx.DB
	executor    sqlxExecutor
	retryPolicy RetryPolicy
}

type sqlxExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
	Select(dest any, query string, args ...any) error
	Get(dest any, query string, args ...any) error
}

func Open(uri string) (*DB, error) {
	dsn := sqliteDSN(uri)
	conn, err := sqlx.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if uri == ":memory:" {
		// Each in-memory SQLite connection is a separate database, so pin to one.
		conn.SetMaxOpenConns(1)
	}

	// Ping to verify the connection and create/open the file.
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	return &DB{conn: conn, retryPolicy: DefaultRetryPolicy()}, nil
}

func sqliteDSN(uri string) string {
	separator := "?"
	if strings.ContainsRune(uri, '?') {
		separator = "&"
	}
	return uri + separator + "_foreign_keys=1&_busy_timeout=5000&_journal_mode=WAL&_synchronous=NORMAL"
}

func (db *DB) Close() error {
	return db.conn.Close()
}

func (db *DB) Init() error {
	if err := db.migrate(context.Background()); err != nil {
		return fmt.Errorf("Init() failed: %w", err)
	}
	return nil
}

// WithTx runs callback against an isolated transaction-scoped database handle.
// The shared DB never stores transaction state, so concurrent callers
// cannot commit, roll back, or join one another's transaction.
func (db *DB) WithTx(ctx context.Context, callback func(*DB) error) error {
	if ctx == nil {
		return errors.New("transaction context is nil")
	}
	if callback == nil {
		return errors.New("transaction callback is nil")
	}
	if db.executor != nil {
		return errors.New("nested transactions are not supported")
	}

	tx, err := db.conn.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	transactionDB := &DB{conn: db.conn, executor: tx, retryPolicy: db.retryPolicy}
	if err := callback(transactionDB); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			return fmt.Errorf("transaction rollback also failed: %w: %w", rollbackErr, err)
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// Atomic makes atomic repository operations composable. A public operation uses
// a new transaction on the shared store and reuses the transaction when its
// caller already supplied a transaction-scoped store.
func (db *DB) Atomic(ctx context.Context, callback func(*DB) error) error {
	if db.executor != nil {
		return callback(db)
	}
	return db.WithTx(ctx, callback)
}

func (db *DB) sqlExecutor() sqlxExecutor {
	if db.executor != nil {
		return db.executor
	}
	return db.conn
}

func (db *DB) Exec(query string, args ...any) (sql.Result, error) {
	return db.sqlExecutor().Exec(query, args...)
}

func (db *DB) Select(dest any, query string, args ...any) error {
	return db.sqlExecutor().Select(dest, query, args...)
}

func (db *DB) Get(dest any, query string, args ...any) error {
	return db.sqlExecutor().Get(dest, query, args...)
}
