// Package querylog records DNS queries to queries.db asynchronously and
// answers the read queries the API needs (recent queries, statistics).
package querylog

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

// Query status values stored in queries.status.
const (
	Forwarded = 1
	Cached    = 2
	Blocked   = 3
	Local     = 4
	Failed    = 5
	Stale     = 6 // expired cache entry served because resolution failed
)

// DNSSEC outcomes stored in queries.dnssec.
const (
	DNSSECNone     = 0 // not applicable (blocked, local, validation off)
	DNSSECSecure   = 1
	DNSSECInsecure = 2
	DNSSECBogus    = 3
	DNSSECSkipped  = 4 // name covered by a negative trust anchor
)

var statusNames = map[int]string{Forwarded: "forwarded", Cached: "cached", Blocked: "blocked", Local: "local", Failed: "failed", Stale: "stale"}

var dnssecNames = map[int]string{DNSSECSecure: "secure", DNSSECInsecure: "insecure", DNSSECBogus: "bogus", DNSSECSkipped: "skipped"}

// StatusName returns the display name of a status.
func StatusName(s int) string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return "unknown"
}

// Entry is one logged query.
type Entry struct {
	TS        time.Time `json:"ts"`
	Client    string    `json:"client"`
	Domain    string    `json:"domain"`
	QType     uint16    `json:"qtype"`
	Status    int       `json:"status"`
	Reason    int       `json:"reason"` // filter.Reason for blocked queries
	Rcode     int       `json:"rcode"`
	ReplyMs   float64   `json:"reply_ms"`
	ListID    int64     `json:"list_id,omitempty"`
	DNSSEC    int       `json:"dnssec"`
	DNSSECStr string    `json:"dnssec_name,omitempty"`
	StatusStr string    `json:"status_name,omitempty"`
	ID        int64     `json:"id,omitempty"`
}

// Logger buffers entries and writes them in batches. A nil *Logger is a no-op.
type Logger struct {
	db   *sql.DB
	ch   chan Entry
	wg   sync.WaitGroup
	once sync.Once
}

// New starts the background writer.
func New(db *sql.DB) *Logger {
	l := &Logger{db: db, ch: make(chan Entry, 8192)}
	l.wg.Add(1)
	go l.run()
	return l
}

// Record queues e; it is dropped (never blocks DNS) if the buffer is full.
func (l *Logger) Record(e Entry) {
	if l == nil {
		return
	}
	select {
	case l.ch <- e:
	default:
	}
}

// Close flushes pending entries and stops the writer.
func (l *Logger) Close() {
	if l == nil {
		return
	}
	l.once.Do(func() { close(l.ch) })
	l.wg.Wait()
}

func (l *Logger) run() {
	defer l.wg.Done()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var buf []Entry
	flush := func() {
		if len(buf) > 0 {
			_ = l.write(buf) // ponytail: write errors drop the batch; the log is best-effort
			buf = buf[:0]
		}
	}
	for {
		select {
		case e, ok := <-l.ch:
			if !ok {
				flush()
				return
			}
			buf = append(buf, e)
			if len(buf) >= 500 {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

func (l *Logger) write(es []Entry) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO queries (ts, client, domain, qtype, status, reply_type, rcode, reply_ms, list_id, dnssec)
		VALUES (?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer st.Close()
	for _, e := range es {
		var list any
		if e.ListID != 0 {
			list = e.ListID
		}
		if _, err := st.Exec(e.TS.UnixMilli(), e.Client, e.Domain, e.QType, e.Status, e.Reason, e.Rcode, e.ReplyMs, list, e.DNSSEC); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// Prune deletes entries older than retention and returns how many.
func Prune(ctx context.Context, db *sql.DB, retention time.Duration) (int64, error) {
	r, err := db.ExecContext(ctx, `DELETE FROM queries WHERE ts < ?`, time.Now().Add(-retention).UnixMilli())
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// Filter narrows Recent. Zero values mean "any".
type Filter struct {
	Domain, Client string // substring match on domain, exact on client
	Status         int
	Before         int64 // id cursor: only rows with id < Before
	Limit          int   // default 100, max 1000
}

// Recent returns matching entries, newest first.
func Recent(ctx context.Context, db *sql.DB, f Filter) ([]Entry, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	q := `SELECT id, ts, client, domain, qtype, status, reply_type, rcode, COALESCE(reply_ms,0), COALESCE(list_id,0), dnssec FROM queries WHERE 1=1`
	var args []any
	if f.Domain != "" {
		q += ` AND instr(domain, ?) > 0`
		args = append(args, f.Domain)
	}
	if f.Client != "" {
		q += ` AND client = ?`
		args = append(args, f.Client)
	}
	if f.Status != 0 {
		q += ` AND status = ?`
		args = append(args, f.Status)
	}
	if f.Before > 0 {
		q += ` AND id < ?`
		args = append(args, f.Before)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var e Entry
		var ms int64
		if err := rows.Scan(&e.ID, &ms, &e.Client, &e.Domain, &e.QType, &e.Status, &e.Reason, &e.Rcode, &e.ReplyMs, &e.ListID, &e.DNSSEC); err != nil {
			return nil, err
		}
		e.TS = time.UnixMilli(ms)
		e.StatusStr = StatusName(e.Status)
		e.DNSSECStr = dnssecNames[e.DNSSEC]
		out = append(out, e)
	}
	return out, rows.Err()
}

// Count is a name with a hit count.
type Count struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Bucket is one timeline slice.
type Bucket struct {
	Start   int64 `json:"start"` // unix seconds
	Total   int64 `json:"total"`
	Blocked int64 `json:"blocked"`
}

// Stats summarises queries since a point in time.
type Stats struct {
	Total      int64            `json:"total"`
	Blocked    int64            `json:"blocked"`
	ByStatus   map[string]int64 `json:"by_status"`
	DNSSEC     map[string]int64 `json:"dnssec"` // secure / insecure / bogus / skipped
	TopDomains []Count          `json:"top_domains"`
	TopBlocked []Count          `json:"top_blocked"`
	TopClients []Count          `json:"top_clients"`
	Timeline   []Bucket         `json:"timeline"`
}

// Summary computes Stats for queries since `since`, with the timeline split
// into buckets of the given width.
func Summary(ctx context.Context, db *sql.DB, since time.Time, bucket time.Duration, top int) (Stats, error) {
	st := Stats{ByStatus: map[string]int64{}, DNSSEC: map[string]int64{}}
	ms := since.UnixMilli()
	dr, err := db.QueryContext(ctx, `SELECT dnssec, COUNT(*) FROM queries WHERE ts >= ? AND dnssec > 0 GROUP BY dnssec`, ms)
	if err != nil {
		return st, err
	}
	for dr.Next() {
		var d int
		var n int64
		if err := dr.Scan(&d, &n); err != nil {
			dr.Close()
			return st, err
		}
		st.DNSSEC[dnssecNames[d]] = n
	}
	dr.Close()
	rows, err := db.QueryContext(ctx, `SELECT status, COUNT(*) FROM queries WHERE ts >= ? GROUP BY status`, ms)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var s int
		var n int64
		if err := rows.Scan(&s, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.ByStatus[StatusName(s)] = n
		st.Total += n
		if s == Blocked {
			st.Blocked = n
		}
	}
	rows.Close()

	topq := func(col string, where string) ([]Count, error) {
		r, err := db.QueryContext(ctx, `SELECT `+col+`, COUNT(*) c FROM queries WHERE ts >= ? `+where+
			` GROUP BY `+col+` ORDER BY c DESC LIMIT ?`, ms, top)
		if err != nil {
			return nil, err
		}
		defer r.Close()
		out := []Count{}
		for r.Next() {
			var c Count
			if err := r.Scan(&c.Name, &c.Count); err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, r.Err()
	}
	if st.TopDomains, err = topq("domain", "AND status != 3"); err != nil {
		return st, err
	}
	if st.TopBlocked, err = topq("domain", "AND status = 3"); err != nil {
		return st, err
	}
	if st.TopClients, err = topq("client", ""); err != nil {
		return st, err
	}

	bms := bucket.Milliseconds()
	if bms <= 0 {
		bms = 600000
	}
	r, err := db.QueryContext(ctx, `SELECT (ts/?)*? b, COUNT(*), SUM(status=3) FROM queries WHERE ts >= ? GROUP BY b ORDER BY b`, bms, bms, ms)
	if err != nil {
		return st, err
	}
	defer r.Close()
	st.Timeline = []Bucket{}
	for r.Next() {
		var b Bucket
		var start int64
		if err := r.Scan(&start, &b.Total, &b.Blocked); err != nil {
			return st, err
		}
		b.Start = start / 1000
		st.Timeline = append(st.Timeline, b)
	}
	return st, r.Err()
}
