package gravity

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// adlist.status values written by Update.
const (
	StatusOK          = 1 // downloaded and parsed
	StatusStale       = 3 // download failed; previous rows kept
	StatusUnavailable = 4 // download failed; nothing cached
)

// Result summarises an Update run.
type Result struct {
	Lists   int
	Failed  int
	Domains int // rows written this run
}

// AddAdlist registers a blocklist in the Default group (id 0).
func AddAdlist(ctx context.Context, db *sql.DB, address, comment string) (int64, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO adlist(address, comment) VALUES (?, ?)`, address, comment)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `INSERT INTO adlist_by_group(adlist_id, group_id) VALUES (?, 0)`, id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

type listResult struct {
	id      int64
	address string
	domains []string // sorted, deduplicated
	invalid int
	err     error
}

// Update downloads every enabled adlist and rewrites gravity in one
// transaction. A list that fails to download keeps its previous rows.
func Update(ctx context.Context, db *sql.DB, f *Fetcher, log *slog.Logger) (Result, error) {
	var res Result
	type src struct {
		id   int64
		addr string
	}
	rows, err := db.QueryContext(ctx, `SELECT id, address FROM adlist WHERE enabled = 1 ORDER BY id`)
	if err != nil {
		return res, err
	}
	var srcs []src
	for rows.Next() {
		var s src
		if err := rows.Scan(&s.id, &s.addr); err != nil {
			rows.Close()
			return res, err
		}
		srcs = append(srcs, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	res.Lists = len(srcs)

	// Download and parse with bounded concurrency; one writer applies results.
	out := make(chan listResult)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, s := range srcs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := fetchOne(ctx, f, s.id, s.addr)
			select {
			case out <- r:
			case <-ctx.Done():
			}
		}()
	}
	go func() { wg.Wait(); close(out) }()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	ins, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO gravity(domain, adlist_id) VALUES (?, ?)`)
	if err != nil {
		return res, err
	}
	defer ins.Close()

	now := time.Now().Unix()
	for r := range out {
		if r.err != nil {
			res.Failed++
			if log != nil {
				log.Warn("adlist download failed", "id", r.id, "address", r.address, "err", r.err)
			}
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM gravity WHERE adlist_id = ?`, r.id).Scan(&n); err != nil {
				return res, err
			}
			st := StatusUnavailable
			if n > 0 {
				st = StatusStale
			}
			if _, err := tx.ExecContext(ctx, `UPDATE adlist SET status = ? WHERE id = ?`, st, r.id); err != nil {
				return res, err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM gravity WHERE adlist_id = ?`, r.id); err != nil {
			return res, err
		}
		for _, d := range r.domains {
			if _, err := ins.ExecContext(ctx, d, r.id); err != nil {
				return res, err
			}
		}
		res.Domains += len(r.domains)
		if _, err := tx.ExecContext(ctx,
			`UPDATE adlist SET number = ?, invalid_domains = ?, status = ?, date_updated = ? WHERE id = ?`,
			len(r.domains), r.invalid, StatusOK, now, r.id); err != nil {
			return res, err
		}
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	// Drop rows belonging to disabled lists.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM gravity WHERE adlist_id NOT IN (SELECT id FROM adlist WHERE enabled = 1)`); err != nil {
		return res, err
	}
	if err := tx.Commit(); err != nil {
		return res, fmt.Errorf("commit gravity: %w", err)
	}
	return res, nil
}

func fetchOne(ctx context.Context, f *Fetcher, id int64, addr string) listResult {
	r := listResult{id: id, address: addr}
	body, err := f.Open(ctx, addr)
	if err != nil {
		r.err = err
		return r
	}
	defer body.Close()
	var ds []string
	_, r.invalid, r.err = Parse(body, func(d string) { ds = append(ds, d) })
	if r.err != nil {
		return r
	}
	slices.Sort(ds)
	r.domains = slices.Compact(ds)
	return r
}
