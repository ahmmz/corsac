package store

import (
	"context"
	"fmt"
)

type databaseMigration struct {
	version int
	name    string
	apply   func(*DB) error
}

var databaseMigrations = []databaseMigration{
	{
		version: 1,
		name:    "initial schema",
		apply: func(store *DB) error {
			_, err := store.Exec(schema)
			return err
		},
	},
	{
		version: 2,
		name:    "canonical local scope",
		apply: func(store *DB) error {
			_, err := store.Exec(`
INSERT INTO hosts (
    address, proxy_scope, version, fingerprint, hostname, os_release,
    seen_first, seen_last, is_honeypot, discovery_sources
)
SELECT
    address, 'local', version, fingerprint, hostname, os_release,
    seen_first, seen_last, is_honeypot, discovery_sources
FROM hosts
WHERE COALESCE(proxy_scope, '') = ''
ON CONFLICT(address, proxy_scope) DO UPDATE SET
    version = CASE WHEN hosts.version IS NULL OR hosts.version = '' THEN excluded.version ELSE hosts.version END,
    fingerprint = CASE WHEN hosts.fingerprint IS NULL OR hosts.fingerprint = '' THEN excluded.fingerprint ELSE hosts.fingerprint END,
    hostname = CASE WHEN hosts.hostname IS NULL OR hosts.hostname = '' THEN excluded.hostname ELSE hosts.hostname END,
    os_release = CASE WHEN hosts.os_release IS NULL OR hosts.os_release = '' THEN excluded.os_release ELSE hosts.os_release END,
    seen_first = CASE WHEN hosts.seen_first IS NULL THEN excluded.seen_first ELSE hosts.seen_first END,
    seen_last = CASE WHEN hosts.seen_last IS NULL OR excluded.seen_last > hosts.seen_last THEN excluded.seen_last ELSE hosts.seen_last END,
    is_honeypot = hosts.is_honeypot OR excluded.is_honeypot,
    discovery_sources = CASE WHEN hosts.discovery_sources IS NULL OR hosts.discovery_sources = '' THEN excluded.discovery_sources ELSE hosts.discovery_sources END;

DELETE FROM hosts WHERE COALESCE(proxy_scope, '') = '';

INSERT INTO host_creds (
    address, proxy_scope, user, secret, cred_type, last_tested, result,
    is_root, has_sudo, sudo_nopasswd
)
SELECT
    address, 'local', user, secret, cred_type, last_tested, result,
    is_root, has_sudo, sudo_nopasswd
FROM host_creds
WHERE COALESCE(proxy_scope, '') = ''
ON CONFLICT(address, proxy_scope, user, secret) DO UPDATE SET
    cred_type = CASE WHEN host_creds.cred_type IS NULL OR host_creds.cred_type = '' THEN excluded.cred_type ELSE host_creds.cred_type END,
    last_tested = CASE WHEN host_creds.last_tested IS NULL OR excluded.last_tested > host_creds.last_tested THEN excluded.last_tested ELSE host_creds.last_tested END,
    result = CASE WHEN host_creds.result IS NULL OR host_creds.result = '' THEN excluded.result ELSE host_creds.result END,
    is_root = host_creds.is_root OR excluded.is_root,
    has_sudo = host_creds.has_sudo OR excluded.has_sudo,
    sudo_nopasswd = host_creds.sudo_nopasswd OR excluded.sudo_nopasswd;

DELETE FROM host_creds WHERE COALESCE(proxy_scope, '') = '';
UPDATE host_changes SET proxy_scope = 'local' WHERE COALESCE(proxy_scope, '') = '';
UPDATE collection_sessions SET proxy_scope = 'local' WHERE COALESCE(proxy_scope, '') = '';
`)
			return err
		},
	},
	{
		version: 3,
		name:    "scoped host integrity",
		apply: func(store *DB) error {
			_, err := store.Exec(`
CREATE TABLE hosts_v3 (
    address TEXT NOT NULL CHECK (trim(address) <> ''),
    proxy_scope TEXT NOT NULL DEFAULT 'local' CHECK (trim(proxy_scope) <> ''),
    version TEXT,
    fingerprint TEXT DEFAULT '',
    hostname TEXT DEFAULT '',
    os_release TEXT DEFAULT '',
    seen_first REAL,
    seen_last REAL,
    is_honeypot BOOLEAN DEFAULT 0,
    discovery_sources TEXT DEFAULT '',
    PRIMARY KEY (address, proxy_scope)
);
INSERT INTO hosts_v3 SELECT * FROM hosts
WHERE address IS NOT NULL AND trim(address) <> ''
  AND proxy_scope IS NOT NULL AND trim(proxy_scope) <> '';

CREATE TABLE host_creds_v3 (
    address TEXT NOT NULL,
    proxy_scope TEXT NOT NULL DEFAULT 'local' CHECK (trim(proxy_scope) <> ''),
    user TEXT NOT NULL,
    secret TEXT NOT NULL,
    cred_type TEXT DEFAULT 'password',
    last_tested REAL,
    result TEXT,
    is_root BOOLEAN DEFAULT 0,
    has_sudo BOOLEAN DEFAULT 0,
    sudo_nopasswd BOOLEAN DEFAULT 0,
    PRIMARY KEY (address, proxy_scope, user, secret),
    FOREIGN KEY (address, proxy_scope) REFERENCES hosts_v3(address, proxy_scope) ON DELETE CASCADE
);
INSERT INTO host_creds_v3 SELECT hc.* FROM host_creds hc
JOIN hosts_v3 h ON h.address = hc.address AND h.proxy_scope = hc.proxy_scope
WHERE hc.user IS NOT NULL AND hc.secret IS NOT NULL;

CREATE TABLE host_changes_v3 (
    time REAL,
    address TEXT NOT NULL,
    proxy_scope TEXT NOT NULL DEFAULT 'local' CHECK (trim(proxy_scope) <> ''),
    type TEXT,
    old TEXT,
    new TEXT,
    FOREIGN KEY (address, proxy_scope) REFERENCES hosts_v3(address, proxy_scope) ON DELETE CASCADE
);
INSERT INTO host_changes_v3 SELECT hc.* FROM host_changes hc
JOIN hosts_v3 h ON h.address = hc.address AND h.proxy_scope = hc.proxy_scope;

CREATE TABLE collection_sessions_v3 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL,
    proxy_scope TEXT NOT NULL DEFAULT 'local' CHECK (trim(proxy_scope) <> ''),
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
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (address, proxy_scope) REFERENCES hosts_v3(address, proxy_scope) ON DELETE CASCADE
);
INSERT INTO collection_sessions_v3 SELECT cs.* FROM collection_sessions cs
JOIN hosts_v3 h ON h.address = cs.address AND h.proxy_scope = cs.proxy_scope;

CREATE TABLE collection_items_v3 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    size_bytes INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(session_id) REFERENCES collection_sessions_v3(id) ON DELETE CASCADE
);
INSERT INTO collection_items_v3 SELECT ci.* FROM collection_items ci
JOIN collection_sessions_v3 cs ON cs.id = ci.session_id;

DROP TABLE collection_items;
DROP TABLE collection_sessions;
DROP TABLE host_changes;
DROP TABLE host_creds;
DROP TABLE hosts;

ALTER TABLE hosts_v3 RENAME TO hosts;
ALTER TABLE host_creds_v3 RENAME TO host_creds;
ALTER TABLE host_changes_v3 RENAME TO host_changes;
ALTER TABLE collection_sessions_v3 RENAME TO collection_sessions;
ALTER TABLE collection_items_v3 RENAME TO collection_items;

CREATE INDEX idx_collection_sessions_address ON collection_sessions(address, proxy_scope);
CREATE INDEX idx_collection_sessions_status ON collection_sessions(status);
CREATE INDEX idx_collection_sessions_started ON collection_sessions(started_at);
CREATE INDEX idx_collection_items_session ON collection_items(session_id);
CREATE INDEX idx_collection_items_type ON collection_items(type);
CREATE INDEX idx_collection_items_status ON collection_items(status);
CREATE INDEX idx_host_creds_verified ON host_creds(result) WHERE result IN ('exec', 'tunnel', 'auth');
CREATE INDEX idx_host_creds_type ON host_creds(cred_type);
`)
			return err
		},
	},
	{
		version: 4,
		name:    "collection state integrity",
		apply: func(store *DB) error {
			_, err := store.Exec(`
CREATE TABLE collection_sessions_v4 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL,
    proxy_scope TEXT NOT NULL DEFAULT 'local' CHECK (trim(proxy_scope) <> ''),
    user TEXT NOT NULL CHECK (trim(user) <> ''),
    profile TEXT NOT NULL CHECK (trim(profile) <> ''),
    started_at DATETIME NOT NULL,
    completed_at DATETIME,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed', 'partial', 'paused', 'cancelled')),
    total_items INTEGER NOT NULL DEFAULT 0 CHECK (total_items >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    failed_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
    total_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    error TEXT,
    metadata TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (address, proxy_scope) REFERENCES hosts(address, proxy_scope) ON DELETE CASCADE
);
INSERT INTO collection_sessions_v4
SELECT id, address, proxy_scope, user, profile, started_at, completed_at,
       CASE WHEN status IN ('running', 'completed', 'failed', 'partial', 'paused', 'cancelled') THEN status ELSE 'failed' END,
       max(COALESCE(total_items, 0), 0),
       max(COALESCE(success_count, 0), 0),
       max(COALESCE(failed_count, 0), 0),
       max(COALESCE(total_bytes, 0), 0), error, metadata, created_at
FROM collection_sessions
WHERE trim(user) <> '' AND trim(profile) <> '';

CREATE TABLE collection_items_v4 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('file', 'directory', 'command')),
    source TEXT NOT NULL CHECK (trim(source) <> ''),
    status TEXT NOT NULL CHECK (status IN ('pending', 'success', 'failed', 'skipped')),
    error TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (session_id, type, source),
    FOREIGN KEY(session_id) REFERENCES collection_sessions_v4(id) ON DELETE CASCADE
);
INSERT INTO collection_items_v4
SELECT ci.id, ci.session_id, ci.type, ci.source, ci.status, ci.error,
       max(COALESCE(ci.size_bytes, 0), 0), ci.created_at
FROM collection_items ci
JOIN collection_sessions_v4 cs ON cs.id = ci.session_id
WHERE ci.type IN ('file', 'directory', 'command')
  AND ci.status IN ('pending', 'success', 'failed', 'skipped')
  AND trim(ci.source) <> ''
  AND ci.id = (
      SELECT max(latest.id) FROM collection_items latest
      WHERE latest.session_id = ci.session_id
        AND latest.type = ci.type
        AND latest.source = ci.source
  );

DROP TABLE collection_items;
DROP TABLE collection_sessions;
ALTER TABLE collection_sessions_v4 RENAME TO collection_sessions;
ALTER TABLE collection_items_v4 RENAME TO collection_items;

CREATE INDEX idx_collection_sessions_address ON collection_sessions(address, proxy_scope);
CREATE INDEX idx_collection_sessions_status ON collection_sessions(status);
CREATE INDEX idx_collection_sessions_started ON collection_sessions(started_at);
CREATE INDEX idx_collection_items_session ON collection_items(session_id);
CREATE INDEX idx_collection_items_type ON collection_items(type);
CREATE INDEX idx_collection_items_status ON collection_items(status);
`)
			return err
		},
	},
	{
		version: 5,
		name:    "durable verification retry scheduling",
		apply: func(store *DB) error {
			_, err := store.Exec(`
ALTER TABLE host_creds ADD COLUMN next_retry_at INTEGER NOT NULL DEFAULT 0 CHECK (next_retry_at >= 0);
ALTER TABLE host_creds ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0);
CREATE INDEX idx_host_creds_retry_eligibility
    ON host_creds(proxy_scope, next_retry_at, result);
`)
			return err
		},
	},
	{
		version: 6,
		name:    "explicit collection item lifecycle",
		apply: func(store *DB) error {
			_, err := store.Exec(`
CREATE TABLE collection_items_v6 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('file', 'directory', 'command')),
    source TEXT NOT NULL CHECK (trim(source) <> ''),
    status TEXT NOT NULL CHECK (status IN ('pending', 'running', 'success', 'failed', 'skipped', 'timeout', 'cancelled')),
    error TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (session_id, type, source),
    FOREIGN KEY(session_id) REFERENCES collection_sessions(id) ON DELETE CASCADE
);
INSERT INTO collection_items_v6
SELECT id, session_id, type, source,
       CASE WHEN status IN ('pending', 'success', 'failed', 'skipped') THEN status ELSE 'failed' END,
       error, size_bytes, created_at
FROM collection_items;
DROP TABLE collection_items;
ALTER TABLE collection_items_v6 RENAME TO collection_items;
CREATE INDEX idx_collection_items_session ON collection_items(session_id);
CREATE INDEX idx_collection_items_type ON collection_items(type);
CREATE INDEX idx_collection_items_status ON collection_items(status);
`)
			return err
		},
	},
	{
		version: 7,
		name:    "verified access index terminology",
		apply: func(store *DB) error {
			_, err := store.Exec(`
DROP INDEX IF EXISTS idx_host_creds_breached;
CREATE INDEX IF NOT EXISTS idx_host_creds_verified
    ON host_creds(result) WHERE result IN ('exec', 'tunnel', 'auth');
`)
			return err
		},
	},
	{
		version: 8,
		name:    "record collection output directories",
		apply: func(store *DB) error {
			_, err := store.Exec("ALTER TABLE collection_sessions ADD COLUMN output_dir TEXT NOT NULL DEFAULT ''")
			return err
		},
	},
}

func (db *DB) migrate(ctx context.Context) error {
	var currentVersion int
	if err := db.Get(&currentVersion, "PRAGMA user_version"); err != nil {
		return err
	}
	latestVersion := databaseMigrations[len(databaseMigrations)-1].version
	if currentVersion > latestVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", currentVersion, latestVersion)
	}

	for _, migration := range databaseMigrations {
		if migration.version <= currentVersion {
			continue
		}
		err := db.WithTx(ctx, func(tx *DB) error {
			if err := migration.apply(tx); err != nil {
				return fmt.Errorf("apply migration %d (%s): %w", migration.version, migration.name, err)
			}
			_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", migration.version))
			return err
		})
		if err != nil {
			return err
		}
		currentVersion = migration.version
	}
	return nil
}
