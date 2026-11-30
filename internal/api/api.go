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
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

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
	Status  func() any // resolver health for GET /api/status; nil = empty object
	Token   string     // bearer token; empty disables auth (bind to localhost only)

	mu       sync.Mutex
	updating bool
	lastRun  string
}

// Handler returns the HTTP handler: /api/* plus the web UI at /.
func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/stats", a.stats)
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, _ *http.Request) {
		var v any = map[string]any{}
		if a.Status != nil {
			v = a.Status()
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /api/queries", a.queries)
	mux.HandleFunc("GET /api/blocking", a.getBlocking)
	mux.HandleFunc("POST /api/blocking", a.setBlocking)
	mux.HandleFunc("GET /api/gravity", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		defer a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"updating": a.updating, "last": a.lastRun})
	})
	mux.HandleFunc("POST /api/gravity", a.updateGravity)
	mux.HandleFunc("POST /api/adlists/{id}/update", a.updateAdlist)

	for name, r := range resources {
		mux.HandleFunc("GET /api/"+name, a.list(name, r))
		mux.HandleFunc("POST /api/"+name, a.create(r))
		if name != "clients" { // client has no enabled column
			mux.HandleFunc("PATCH /api/"+name+"/{id}", a.toggle(r))
		}
		mux.HandleFunc("DELETE /api/"+name+"/{id}", a.remove(name, r))
		if j, ok := junctions[name]; ok {
			mux.HandleFunc("PUT /api/"+name+"/{id}/groups", a.setGroups(j))
		}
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

func (a *API) updateGravity(w http.ResponseWriter, _ *http.Request) { a.startUpdate(w, 0) }

// updateAdlist re-downloads a single adlist: POST /api/adlists/{id}/update.
func (a *API) updateAdlist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 400, errors.New("bad adlist id"))
		return
	}
	var n int
	if err := a.Gravity.QueryRowContext(r.Context(), `SELECT count(*) FROM adlist WHERE id = ? AND enabled = 1`, id).Scan(&n); err != nil {
		fail(w, 500, err)
		return
	}
	if n == 0 {
		fail(w, 404, errors.New("no enabled adlist with that id"))
		return
	}
	a.startUpdate(w, id)
}

// startUpdate runs a gravity update in the background (id 0 = every list).
func (a *API) startUpdate(w http.ResponseWriter, id int64) {
	a.mu.Lock()
	if a.updating {
		a.mu.Unlock()
		fail(w, 409, errors.New("update already running"))
		return
	}
	a.updating = true
	a.mu.Unlock()
	go func() {
		res, err := gravity.UpdateList(context.Background(), a.Gravity, &gravity.Fetcher{}, nil, id)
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
	"groups": {`"group"`, func(ctx context.Context, a *API, in map[string]any) error {
		if strings.TrimSpace(str(in, "name")) == "" {
			return errors.New("name required")
		}
		_, err := a.Gravity.ExecContext(ctx, `INSERT INTO "group"(name, description) VALUES (?, ?)`, strings.TrimSpace(str(in, "name")), str(in, "description"))
		return err
	}},
	"clients": {"client", func(ctx context.Context, a *API, in map[string]any) error {
		ip := strings.TrimSpace(str(in, "ip"))
		if _, err := netip.ParsePrefix(ip); err != nil {
			if _, err := netip.ParseAddr(ip); err != nil {
				return errors.New("ip must be an address or CIDR")
			}
		}
		groups := []any{0.0} // Default group unless told otherwise
		if g, ok := in["groups"].([]any); ok {
			groups = g
		}
		tx, err := a.Gravity.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		res, err := tx.ExecContext(ctx, `INSERT INTO client(ip, comment) VALUES (?, ?)`, ip, str(in, "comment"))
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		for _, g := range groups {
			f, _ := g.(float64)
			if _, err := tx.ExecContext(ctx, `INSERT INTO client_by_group VALUES (?, ?)`, id, int(f)); err != nil {
				return err
			}
		}
		return tx.Commit()
	}},
	"conditional": {"conditional_forward", func(ctx context.Context, a *API, in map[string]any) error {
		return localdns.AddConditional(ctx, a.Gravity, str(in, "match"), str(in, "server"))
	}},
	// Negative trust anchor: {"domain":"example.com","hours":24}; hours omitted/0 = never expires.
	"dnssec-skip": {"dnssec_skip", func(ctx context.Context, a *API, in map[string]any) error {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(str(in, "domain"))), ".")
		if _, ok := dns.IsDomainName(d); d == "" || !ok || strings.ContainsAny(d, " \t/") {
			return errors.New("domain required")
		}
		var exp any
		if h := num(in, "hours"); h > 0 {
			exp = time.Now().Add(time.Duration(h) * time.Hour).Unix()
		}
		_, err := a.Gravity.ExecContext(ctx, `INSERT INTO dnssec_skip(domain, expires, comment) VALUES (?,?,?)`, d, exp, str(in, "comment"))
		return err
	}},
}

// junctions maps a resource to its group-membership table and id column.
var junctions = map[string][2]string{
	"adlists": {"adlist_by_group", "adlist_id"},
	"domains": {"domainlist_by_group", "domainlist_id"},
	"clients": {"client_by_group", "client_id"},
}

// listQueries overrides the default SELECT for resources that show more.
var listQueries = map[string]string{
	"dnssec-skip": `SELECT id, domain, enabled, comment, CASE WHEN expires IS NULL THEN 'never' ELSE datetime(expires, 'unixepoch') END AS expires FROM dnssec_skip ORDER BY id`,
	"clients":     `SELECT c.*, COALESCE((SELECT group_concat(group_id) FROM client_by_group WHERE client_id = c.id), '') AS groups FROM client c ORDER BY id`,
}

// setGroups replaces a row's group memberships: PUT {"groups":[0,2]}.
func (a *API) setGroups(j [2]string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		var in struct {
			Groups []int `json:"groups"`
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
			fail(w, 400, err)
			return
		}
		tx, err := a.Gravity.BeginTx(req.Context(), nil)
		if err != nil {
			fail(w, 500, err)
			return
		}
		defer tx.Rollback()
		id := req.PathValue("id")
		if _, err := tx.Exec(`DELETE FROM `+j[0]+` WHERE `+j[1]+` = ?`, id); err != nil {
			fail(w, 500, err)
			return
		}
		for _, g := range in.Groups {
			if _, err := tx.Exec(`INSERT INTO `+j[0]+`(`+j[1]+`, group_id) VALUES (?, ?)`, id, g); err != nil {
				fail(w, 400, err) // unknown group id violates the foreign key
				return
			}
		}
		if err := tx.Commit(); err != nil {
			fail(w, 500, err)
			return
		}
		a.Reload()
		writeJSON(w, 200, map[string]bool{"ok": true})
	}
}

func (a *API) list(name string, r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		q := listQueries[name]
		if q == "" {
			q = `SELECT * FROM ` + r.table + ` ORDER BY id`
		}
		rows, err := a.Gravity.QueryContext(req.Context(), q)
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

func (a *API) remove(name string, r resource) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if name == "groups" && req.PathValue("id") == "0" {
			fail(w, 400, errors.New("the Default group cannot be deleted"))
			return
		}
		if _, err := a.Gravity.ExecContext(req.Context(), `DELETE FROM `+r.table+` WHERE id=?`, req.PathValue("id")); err != nil {
			fail(w, 500, err)
			return
		}
		a.Reload()
		w.WriteHeader(204)
	}
}
