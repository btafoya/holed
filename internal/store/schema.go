package store

// GravityMigrations follows Pi-hole's gravity.db table layout (names and
// core columns) so existing gravity databases remain readable. Verify against
// pi-hole/FTL before relying on column-level compatibility.
var GravityMigrations = []string{`
CREATE TABLE "group" (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  name TEXT UNIQUE NOT NULL,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  description TEXT
);
INSERT INTO "group" (id, enabled, name, description) VALUES (0, 1, 'Default', 'The default group');

CREATE TABLE adlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  address TEXT UNIQUE NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  comment TEXT,
  date_updated INTEGER,
  number INTEGER NOT NULL DEFAULT 0,
  invalid_domains INTEGER NOT NULL DEFAULT 0,
  status INTEGER NOT NULL DEFAULT 0,
  type INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE adlist_by_group (
  adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
  PRIMARY KEY (adlist_id, group_id)
);

-- type: 0 exact allow, 1 exact deny, 2 regex allow, 3 regex deny
CREATE TABLE domainlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type INTEGER NOT NULL DEFAULT 0,
  domain TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  comment TEXT,
  UNIQUE (domain, type)
);

CREATE TABLE domainlist_by_group (
  domainlist_id INTEGER NOT NULL REFERENCES domainlist(id) ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
  PRIMARY KEY (domainlist_id, group_id)
);

CREATE TABLE client (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ip TEXT NOT NULL UNIQUE,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  date_modified INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  comment TEXT
);

CREATE TABLE client_by_group (
  client_id INTEGER NOT NULL REFERENCES client(id) ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES "group"(id) ON DELETE CASCADE,
  PRIMARY KEY (client_id, group_id)
);

CREATE TABLE gravity (
  domain TEXT NOT NULL,
  adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
  PRIMARY KEY (domain, adlist_id)
);
`, `
-- Allowlist adlists (adlist.type != 0): domains here exempt matching gravity
-- entries, mirroring Pi-hole's antigravity table.
CREATE TABLE antigravity (
  domain TEXT NOT NULL,
  adlist_id INTEGER NOT NULL REFERENCES adlist(id) ON DELETE CASCADE,
  PRIMARY KEY (domain, adlist_id)
);

CREATE TABLE info (
  property TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`, `
-- Local DNS records answered authoritatively (holed's own design).
CREATE TABLE local_record (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('A','AAAA','CNAME','PTR')),
  value TEXT NOT NULL,
  ttl INTEGER NOT NULL DEFAULT 0,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  comment TEXT,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int)),
  UNIQUE (name, type, value)
);

-- Conditional forwarding: match is a domain suffix ("lan") or a CIDR
-- ("192.168.1.0/24", applied to reverse lookups).
CREATE TABLE conditional_forward (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  match TEXT NOT NULL UNIQUE,
  server TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  comment TEXT,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int))
);
`, `
-- Negative trust anchors: names at or below domain skip DNSSEC validation
-- until expires (unix seconds; NULL = never).
CREATE TABLE dnssec_skip (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  expires INTEGER,
  enabled BOOLEAN NOT NULL DEFAULT 1,
  comment TEXT,
  date_added INTEGER NOT NULL DEFAULT (cast(strftime('%s','now') as int))
);
`, `
-- Groups are gone: every rule applies to every client. A client row now only
-- exempts an address or CIDR from filtering while enabled (until expires;
-- NULL = never). Rows from the group era were not exemptions: start them off.
ALTER TABLE client ADD COLUMN enabled BOOLEAN NOT NULL DEFAULT 1;
ALTER TABLE client ADD COLUMN expires INTEGER;
UPDATE client SET enabled = 0;
DROP TABLE client_by_group;
DROP TABLE adlist_by_group;
DROP TABLE domainlist_by_group;
DROP TABLE "group";
`}

// CacheMigrations is cache.db: a throwaway store for the resolver caches.
var CacheMigrations = []string{`
CREATE TABLE entry (
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  val BLOB NOT NULL,
  exp INTEGER NOT NULL,
  PRIMARY KEY (kind, key)
) WITHOUT ROWID;
`}

// QueriesMigrations is holed's own query-log schema (clean design).
var QueriesMigrations = []string{`
CREATE TABLE queries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,            -- unix milliseconds
  client TEXT NOT NULL,
  domain TEXT NOT NULL,
  qtype INTEGER NOT NULL,
  status INTEGER NOT NULL,        -- forwarded/cached/blocked-*/...
  reply_type INTEGER NOT NULL DEFAULT 0,
  rcode INTEGER NOT NULL DEFAULT 0,
  upstream TEXT,
  reply_ms REAL,
  list_id INTEGER
);
CREATE INDEX queries_ts ON queries(ts);
CREATE INDEX queries_domain ON queries(domain);
CREATE INDEX queries_client ON queries(client);
`, `
-- DNSSEC outcome: 0 n/a, 1 secure, 2 insecure, 3 bogus, 4 skipped.
ALTER TABLE queries ADD COLUMN dnssec INTEGER NOT NULL DEFAULT 0;
`, `
-- The dashboard aggregates by time window. These covering indexes let each of its
-- queries read only an index range; the plain ts and domain indexes made the
-- planner scan the whole table. queries_client stays for exact client filters.
DROP INDEX queries_ts;
DROP INDEX queries_domain;
CREATE INDEX queries_ts_status ON queries(ts, status, dnssec);
CREATE INDEX queries_ts_domain ON queries(ts, status, domain);
CREATE INDEX queries_ts_client ON queries(ts, client);
ANALYZE;
`}
