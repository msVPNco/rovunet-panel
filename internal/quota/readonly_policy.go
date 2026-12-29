package quota

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Both consumers must read live committed WAL state using the same store and
// lineage checks. Never open a writer or use an immutable SQLite snapshot.
func readPolicySnapshot(ctx context.Context, dir, server, id string, read func(context.Context, *sql.Tx) error) error {
	if !valid(server) || !valid(id) {
		return ErrConflict
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	path, e := filepath.Abs(filepath.Join(dir, "ledger.sqlite"))
	if e != nil {
		return e
	}
	real, e := filepath.EvalSymlinks(filepath.Dir(path))
	if e != nil || real != filepath.Dir(path) {
		return ErrConflict
	}
	if _, e = os.Lstat(filepath.Join(real, "bootstrap.pending")); !os.IsNotExist(e) {
		return ErrConflict
	}
	if e = secureAncestors(path); e != nil {
		return e
	}
	if e = private(real, true); e != nil {
		return e
	}
	if e = private(path, false); e != nil {
		return e
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if e = private(path+suffix, false); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	addr := url.URL{Scheme: "file", Path: path}
	addr.RawQuery = url.Values{"mode": {"ro"}, "_pragma": {"query_only(ON)", "busy_timeout(250)", "foreign_keys(ON)", "trusted_schema(OFF)"}}.Encode()
	db, e := sql.Open("sqlite", addr.String())
	if e != nil {
		return e
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, e := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var dbID, dbServer, mode string
	var rev, userRev, queryOnly, untrusted int
	if e = tx.QueryRowContext(ctx, "SELECT store_id,server_id,schema_version FROM store_meta WHERE singleton=1").Scan(&dbID, &dbServer, &rev); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&userRev); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); e != nil {
		return e
	}
	if e = tx.QueryRowContext(ctx, "PRAGMA trusted_schema").Scan(&untrusted); e != nil {
		return e
	}
	if dbID != id || dbServer != server || rev != 1 || userRev != 1 || mode != "wal" || queryOnly != 1 || untrusted != 0 {
		return errors.New("read-only quota identity or SQLite policy differs")
	}

	if err := read(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// CheckUnlimited admits only a matching active sampled, non-expiring period.
// A config that says unlimited cannot override the accounting authority.
func CheckUnlimited(ctx context.Context, dir, server, id string, k Key) error {
	if !filepath.IsAbs(dir) || !valid(k.Account) || !valid(k.Period) {
		return ErrConflict
	}
	return readPolicySnapshot(ctx, dir, server, id, func(ctx context.Context, tx *sql.Tx) error {
		var ok int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM periods p JOIN meter_bindings m USING(account,period)
 WHERE p.account=? AND p.period=? AND p.status='active' AND p.limit_kind='unlimited'
 AND p.limit_bytes IS NULL AND p.expires_kind='none' AND p.expires_utc IS NULL
 AND m.traffic_domain='account-total' AND m.authority='sample' AND m.source='legacy-aggregate'`, k.Account, k.Period).Scan(&ok)
		if err != nil || ok != 1 {
			return ErrConflict
		}
		return nil
	})
}
