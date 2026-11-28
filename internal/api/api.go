// Package api serves holed's REST API (and the embedded web UI).
package api

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/gravity"
	"github.com/btafoya/holed/internal/localdns"
	"github.com/btafoya/holed/internal/querylog"
)

//go:embed web
var webFS embed.FS

// API holds what the handlers need. Reload re-reads rules after any change;
// UpdateGravity downloads lists and rebuilds gravity.
type API struct {
	Gravity *sql.DB
	Queries *sql.DB
	Filter  *filter.Filter
	Reload  func()
	Token   string // bearer token; empty disables auth (bind to localhost only)

	mu       sync.Mutex
	updating bool
	lastRun  string
}

// Handler returns the HTTP handler: /api/* plus the web UI at /.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/stats", a.stats)
	mux.HandleFunc("GET /api/queries", a.queries)
	mux.HandleFunc("GET /api/blocking", a.getBlocking)
	mux.HandleFunc("POST /api/blocking", a.setBlocking)
	mux.HandleFunc("GET /api/gravity", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"updating": a.updating, "last": a.lastRun})
	})
	mux.HandleFunc("POST /api/gravity", a.updateGravity)

	for name, r := range resources {
		mux.HandleFunc("GET /api/"+name, a.list(r))
		mux.HandleFunc("POST /api/"+name, a.create(r))
		mux.HandleFunc("PATCH /api/"+name+"/{id}", a.toggle(r))
		mux.HandleFunc("DELETE /api/"+name+"/{id}", a.remove(r))
	}
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("/", http.FileServerFS(sub))
	return a.auth(mux)
}

func (a *API) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if a.Token != "" {
				got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if subtle.ConstantTimeCompare([]byte(got), []byte(a.Token)) != 1 {
					fail(w, 401, errors.New("unauthorized"))
					return
				}
			}
			// JSON-only writes force a CORS preflight, which blocks cross-site form CSRF.
			if r.Method != "GET" && r.Method != "DELETE" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				fail(w, 415, errors.New("content-type must be application/json"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (a *API) stats(w http.ResponseWriter, r *http.Request) {
	win := 24 * time.Hour
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			fail(w, 400, errors.New("bad window"))
			return
		}
		win = d
	}
	st, err := querylog.Summary(r.Context(), a.Queries, time.Now().Add(-win), win/48, 10)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, st)
}

func (a *API) queries(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := querylog.Filter{Domain: q.Get("domain"), Client: q.Get("client")}
	f.Status, _ = strconv.Atoi(q.Get("status"))
	f.Before, _ = strconv.ParseInt(q.Get("before"), 10, 64)
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	es, err := querylog.Recent(r.Context(), a.Queries, f)
	if err != nil {
		fail(w, 500, err)
		return
	}
	writeJSON(w, 200, es)
}

func (a *API) getBlocking(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]bool{"enabled": a.Filter.Enabled()})
}

// setBlocking: {"enabled":bool,"seconds":n}. seconds>0 with enabled=false
// disables blocking temporarily.
func (a *API) setBlocking(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
		Seconds int  `json:"seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, 400, err)
		return
	}
	switch {
	case in.Enabled:
		a.Filter.SetEnabled(true)
	case in.Seconds > 0:
		a.Filter.DisableFor(time.Duration(in.Seconds) * time.Second)
	default:
		a.Filter.SetEnabled(false)
	}
	a.getBlocking(w, r)
}

func (a *API) updateGravity(w http.ResponseWriter, _ *http.Request) {
	a.mu.Lock()
	if a.updating {
		a.mu.Unlock()
		fail(w, 409, errors.New("update already running"))
		return
	}
	a.updating = true
	a.mu.Unlock()
	go func() {
		res, err := gravity.Update(context.Background(), a.Gravity, &gravity.Fetcher{}, nil)
		a.mu.Lock()
		a.updating = false
		a.lastRun = time.Now().Format(time.RFC3339) + " ok"
		if err != nil {
			a.lastRun = time.Now().Format(time.RFC3339) + " error: " + err.Error()
		} else if res.Failed > 0 {
			a.lastRun += " (" + strconv.Itoa(res.Failed) + " lists failed)"
		}
		a.mu.Unlock()
		if err == nil {
			a.Reload()
		}
	}()
	writeJSON(w, 202, map[string]bool{"updating": true})
}

// resource describes a gravity.db table exposed as list/create/toggle/delete.
type resource struct {
	table  string
	create func(ctx context.Context, a *API, in map[string]any) error
}

func str(in map[string]any, k string) string { s, _ := in[k].(string); return s }
func num(in map[string]any, k string) int    { f, _ := in[k].(float64); return int(f) }

var resources = map[string]resource{
	"adlists": {"adlist", func(ctx context.Context, a *API, in map[string]any) error {
		if str(in, "address") == "" {
			return errors.New("address required")
		}
		_, err := gravity.AddAdlistType(ctx, a.Gravity, str(in, "address"), str(in, "comment"), num(in, "type"))
		return err
	}},
	"domains": {"domainlist", func(ctx context.Context, a *API, in map[string]any) error {
		d, t := strings.ToLower(strings.TrimSpace(str(in, "domain"))), num(in, "type")
		if d == "" || t < 0 || t > 3 {
			return errors.New("domain and type (0 allow, 1 deny, 2 regex allow, 3 regex deny) required")
		}
		if t >= 2 {
			if _, err := regexp.Compile(d); err != nil {
				return err
			}
		}
		tx, err := a.Gravity.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx, `INSERT INTO domainlist(type, domain, comment) VALUES (?,?,?)`, t, d, str(in, "comment"))
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		if _, err := tx.ExecContext(ctx, `INSERT INTO domainlist_by_group VALUES (?, 0)`, id); err != nil {
			return err
		}
		return tx.Commit()
	}},
	"records": {"local_record", func(ctx context.Context, a *API, in map[string]any) error {
		return localdns.AddRecord(ctx, a.Gravity, str(in, "name"), str(in, "type"), str(in, "value"), num(in, "ttl"))
	}},
	"conditional": {"conditional_forward", func(ctx context.Context, a *API, in map[string]any) error {
		return localdns.AddConditional(ctx, a.Gravity, str(in, "match"), str(in, "server"))
	}},
}

func (a *API) list(r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		rows, err := a.Gravity.QueryContext(req.Context(), `SELECT * FROM `+r.table+` ORDER BY id`)
		if err != nil {
			fail(w, 500, err)
			return
		}
		defer rows.Close()
		cols, _ := rows.Columns()
		out := []map[string]any{}
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				fail(w, 500, err)
				return
			}
			m := map[string]any{}
			for i, c := range cols {
				if b, ok := vals[i].([]byte); ok {
					vals[i] = string(b)
				}
				m[c] = vals[i]
			}
			out = append(out, m)
		}
		writeJSON(w, 200, out)
	}
}

func (a *API) create(r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var in map[string]any
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			fail(w, 400, err)
			return
		}
		if err := r.create(req.Context(), a, in); err != nil {
			fail(w, 400, err)
			return
		}
		a.Reload()
		writeJSON(w, 201, map[string]bool{"ok": true})
	}
}

func (a *API) toggle(r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var in struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			fail(w, 400, err)
			return
		}
		if _, err := a.Gravity.ExecContext(req.Context(), `UPDATE `+r.table+` SET enabled=? WHERE id=?`, in.Enabled, req.PathValue("id")); err != nil {
			fail(w, 500, err)
			return
		}
		a.Reload()
		writeJSON(w, 200, map[string]bool{"ok": true})
	}
}

func (a *API) remove(r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if _, err := a.Gravity.ExecContext(req.Context(), `DELETE FROM `+r.table+` WHERE id=?`, req.PathValue("id")); err != nil {
			fail(w, 500, err)
			return
		}
		a.Reload()
		w.WriteHeader(204)
	}
}
