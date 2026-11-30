// Package persist saves in-memory caches to cache.db and restores them at
// start. The whole table is rewritten each interval, off the query path.
package persist

import (
	"context"
	"database/sql"
	"log/slog"
	"time"
)

// Item is one persisted cache entry. Exp is the hard expiry: expired items
// are dropped on load.
type Item struct {
	Key string
	Val []byte
	Exp time.Time
}

// Source is a cache that can be dumped and restored.
type Source interface {
	Dump() []Item
	Load([]Item)
}

// Save replaces the contents of db with the current state of srcs.
func Save(ctx context.Context, db *sql.DB, srcs map[string]Source) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM entry`); err != nil {
		return err
	}
	st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO entry(kind, key, val, exp) VALUES (?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for kind, s := range srcs {
		for _, it := range s.Dump() {
			if _, err := st.ExecContext(ctx, kind, it.Key, it.Val, it.Exp.Unix()); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Load restores every unexpired item into its source.
func Load(ctx context.Context, db *sql.DB, srcs map[string]Source, now time.Time) error {
	for kind, s := range srcs {
		rows, err := db.QueryContext(ctx, `SELECT key, val, exp FROM entry WHERE kind = ? AND exp > ?`, kind, now.Unix())
		if err != nil {
			return err
		}
		var items []Item
		for rows.Next() {
			var it Item
			var exp int64
			if err := rows.Scan(&it.Key, &it.Val, &exp); err != nil {
				rows.Close()
				return err
			}
			it.Exp = time.Unix(exp, 0)
			items = append(items, it)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		s.Load(items)
	}
	return nil
}

// Run saves every interval and once more when ctx ends, then returns.
func Run(ctx context.Context, db *sql.DB, srcs map[string]Source, every time.Duration, log *slog.Logger) {
	save := func(c context.Context) {
		if err := Save(c, db, srcs); err != nil && log != nil {
			log.Warn("cache.db save failed", "err", err)
		}
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			save(ctx)
		case <-ctx.Done():
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			save(c)
			cancel()
			return
		}
	}
}
