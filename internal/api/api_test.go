package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/store"
)

func setup(t *testing.T, token string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	dir := t.TempDir()
	g, err := store.OpenGravity(filepath.Join(dir, "g.db"))
	if err != nil {
		t.Fatal(err)
	}
	q, err := store.OpenQueries(filepath.Join(dir, "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close(); q.Close() })
	reloads := new(atomic.Int32)
	f := &filter.Filter{}
	f.SetEnabled(true)
	a := &API{Gravity: g, Queries: q, Filter: f, Reload: func() { reloads.Add(1) }, Token: token}
	s := httptest.NewServer(a.Handler())
	t.Cleanup(s.Close)
	return s, reloads
}

func do(t *testing.T, method, url, token, body string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, []byte(b.String())
}

func TestAuth(t *testing.T) {
	s, _ := setup(t, "secret")
	if r, _ := do(t, "GET", s.URL+"/api/blocking", "", ""); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r, _ := do(t, "GET", s.URL+"/api/blocking", "secret", ""); r.StatusCode != 200 {
		t.Fatalf("token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest("POST", s.URL+"/api/blocking", strings.NewReader("enabled=0"))
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 415 {
		t.Fatalf("form post: %d", r.StatusCode)
	}
}

func TestCRUDAndBlocking(t *testing.T) {
	s, reloads := setup(t, "")
	if r, b := do(t, "POST", s.URL+"/api/domains", "", `{"domain":"Bad.Example","type":1}`); r.StatusCode != 201 {
		t.Fatalf("create: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "POST", s.URL+"/api/domains", "", `{"domain":"(","type":3}`); r.StatusCode != 400 {
		t.Fatalf("bad regex: %d", r.StatusCode)
	}
	_, b := do(t, "GET", s.URL+"/api/domains", "", "")
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 || rows[0]["domain"] != "bad.example" {
		t.Fatalf("list: %s", b)
	}
	if r, _ := do(t, "PATCH", s.URL+"/api/domains/1", "", `{"enabled":false}`); r.StatusCode != 200 {
		t.Fatal("patch")
	}
	if r, _ := do(t, "DELETE", s.URL+"/api/domains/1", "", ""); r.StatusCode != 204 {
		t.Fatal("delete")
	}
	if r, b := do(t, "POST", s.URL+"/api/records", "", `{"name":"nas.lan","type":"A","value":"192.168.1.5"}`); r.StatusCode != 201 {
		t.Fatalf("record: %d %s", r.StatusCode, b)
	}
	if reloads.Load() < 4 {
		t.Fatalf("reloads = %d", reloads.Load())
	}
	do(t, "POST", s.URL+"/api/blocking", "", `{"enabled":false}`)
	_, b = do(t, "GET", s.URL+"/api/blocking", "", "")
	if !strings.Contains(string(b), `false`) {
		t.Fatalf("blocking: %s", b)
	}
	if r, _ := do(t, "GET", s.URL+"/api/stats", "", ""); r.StatusCode != 200 {
		t.Fatal("stats")
	}
	if r, _ := do(t, "GET", s.URL+"/api/queries?limit=5", "", ""); r.StatusCode != 200 {
		t.Fatal("queries")
	}
}

func TestGroupsAndClients(t *testing.T) {
	s, _ := setup(t, "")
	if r, b := do(t, "POST", s.URL+"/api/groups", "", `{"name":"kids"}`); r.StatusCode != 201 {
		t.Fatalf("group: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "DELETE", s.URL+"/api/groups/0", "", ""); r.StatusCode != 400 {
		t.Fatalf("default group deleted: %d", r.StatusCode)
	}
	if r, b := do(t, "POST", s.URL+"/api/clients", "", `{"ip":"10.0.0.0/24","groups":[1]}`); r.StatusCode != 201 {
		t.Fatalf("client: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "POST", s.URL+"/api/clients", "", `{"ip":"nope"}`); r.StatusCode != 400 {
		t.Fatalf("bad ip: %d", r.StatusCode)
	}
	if r, b := do(t, "PUT", s.URL+"/api/clients/1/groups", "", `{"groups":[0,1]}`); r.StatusCode != 200 {
		t.Fatalf("put groups: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "PUT", s.URL+"/api/clients/1/groups", "", `{"groups":[99]}`); r.StatusCode != 400 {
		t.Fatalf("unknown group accepted: %d", r.StatusCode)
	}
	_, b := do(t, "GET", s.URL+"/api/clients", "", "")
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 || rows[0]["groups"] != "0,1" {
		t.Fatalf("clients: %s", b)
	}
}

func TestUpdateSingleAdlist(t *testing.T) {
	s, reloads := setup(t, "")
	list := filepath.Join(t.TempDir(), "l.txt")
	os.WriteFile(list, []byte("one.example\n"), 0o600)
	if r, b := do(t, "POST", s.URL+"/api/adlists", "", `{"address":"`+list+`"}`); r.StatusCode != 201 {
		t.Fatalf("create: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "POST", s.URL+"/api/adlists/99/update", "", `{}`); r.StatusCode != 404 {
		t.Fatalf("unknown id: %d", r.StatusCode)
	}
	before := reloads.Load()
	if r, b := do(t, "POST", s.URL+"/api/adlists/1/update", "", `{}`); r.StatusCode != 202 {
		t.Fatalf("update: %d %s", r.StatusCode, b)
	}
	for range 100 { // wait for the background update to finish and reload rules
		if reloads.Load() > before {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("update did not complete")
}

func TestDNSSECSkipAndStatus(t *testing.T) {
	s, reloads := setup(t, "")
	if r, b := do(t, "POST", s.URL+"/api/dnssec-skip", "", `{"domain":"Broken.Example.","hours":2}`); r.StatusCode != 201 {
		t.Fatalf("create: %d %s", r.StatusCode, b)
	}
	if r, _ := do(t, "POST", s.URL+"/api/dnssec-skip", "", `{"domain":"two words"}`); r.StatusCode != 400 {
		t.Fatalf("bad domain: %d", r.StatusCode)
	}
	if r, _ := do(t, "POST", s.URL+"/api/dnssec-skip", "", `{"domain":"broken.example"}`); r.StatusCode != 400 {
		t.Fatalf("duplicate: %d", r.StatusCode)
	}
	_, b := do(t, "GET", s.URL+"/api/dnssec-skip", "", "")
	var rows []map[string]any
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) != 1 || rows[0]["domain"] != "broken.example" || rows[0]["expires"] == "never" {
		t.Fatalf("list: %s", b)
	}
	if reloads.Load() == 0 {
		t.Fatal("create did not reload")
	}
	if r, _ := do(t, "DELETE", s.URL+"/api/dnssec-skip/1", "", ""); r.StatusCode != 204 {
		t.Fatal("delete")
	}
	if r, b := do(t, "GET", s.URL+"/api/status", "", ""); r.StatusCode != 200 || string(b) == "" {
		t.Fatalf("status: %d %s", r.StatusCode, b)
	}
}
