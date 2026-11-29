// Command holed is a DNS sinkhole (Pi-hole-style) with no dnsmasq dependency.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/btafoya/holed/internal/api"
	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/config"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/gravity"
	"github.com/btafoya/holed/internal/localdns"
	"github.com/btafoya/holed/internal/querylog"
	"github.com/btafoya/holed/internal/resolver"
	"github.com/btafoya/holed/internal/server"
	"github.com/btafoya/holed/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "holed:", err)
		os.Exit(1)
	}
}

func run() error {
	cfgPath := flag.String("config", "", "path to holed.toml (defaults if empty)")
	check := flag.Bool("check", false, "validate config and exit")
	updateGravity := flag.Bool("gravity", false, "download blocklists, rebuild gravity and exit")
	addList := flag.String("add-list", "", "register a blocklist URL or file path and exit")
	addRecord := flag.String("add-record", "", "add a local record 'name,TYPE,value[,ttl]' (TYPE: A, AAAA, CNAME, PTR) and exit")
	addCond := flag.String("add-conditional", "", "add a conditional forward 'match,server' (domain suffix or CIDR) and exit")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("config ok")
		return nil
	}
	log := cfg.NewLogger()

	gdb, err := store.OpenGravity(cfg.Storage.GravityDB)
	if err != nil {
		return fmt.Errorf("gravity db: %w", err)
	}
	defer gdb.Close()
	ctx0 := context.Background()
	if *addList != "" {
		id, err := gravity.AddAdlist(ctx0, gdb, *addList, "")
		if err != nil {
			return err
		}
		fmt.Printf("added adlist %d (run -gravity to download it)\n", id)
		return nil
	}
	if *addRecord != "" {
		f := strings.Split(*addRecord, ",")
		if len(f) < 3 || len(f) > 4 {
			return fmt.Errorf("-add-record wants name,TYPE,value[,ttl]")
		}
		ttl := 0
		if len(f) == 4 {
			if _, err := fmt.Sscan(f[3], &ttl); err != nil {
				return fmt.Errorf("bad ttl %q", f[3])
			}
		}
		if err := localdns.AddRecord(ctx0, gdb, f[0], f[1], f[2], ttl); err != nil {
			return err
		}
		fmt.Println("record added (send SIGHUP to a running server to apply)")
		return nil
	}
	if *addCond != "" {
		f := strings.SplitN(*addCond, ",", 2)
		if len(f) != 2 {
			return fmt.Errorf("-add-conditional wants match,server")
		}
		if err := localdns.AddConditional(ctx0, gdb, f[0], f[1]); err != nil {
			return err
		}
		fmt.Println("conditional forward added (send SIGHUP to a running server to apply)")
		return nil
	}
	if *updateGravity {
		res, err := gravity.Update(ctx0, gdb, &gravity.Fetcher{}, log)
		if err != nil {
			return err
		}
		fmt.Printf("gravity updated: %d lists (%d failed), %d domains written\n", res.Lists, res.Failed, res.Domains)
		return nil
	}
	qdb, err := store.OpenQueries(cfg.Storage.QueriesDB)
	if err != nil {
		return fmt.Errorf("queries db: %w", err)
	}
	defer qdb.Close()

	flt := &filter.Filter{}
	flt.SetEnabled(cfg.Blocking.Enabled)
	reload := func() {
		st, err := flt.Reload(ctx0, gdb)
		if err != nil {
			log.Error("filter reload failed; keeping previous rules", "err", err)
			return
		}
		log.Info("filter loaded", "gravity", st.Gravity, "antigravity", st.Antigravity,
			"exact_allow", st.ExactAllow, "exact_deny", st.ExactDeny,
			"regex_allow", st.RegexAllow, "regex_deny", st.RegexDeny,
			"invalid_regex", st.InvalidRegex, "clients", st.Clients)
	}
	zone := &localdns.Zone{}
	var upstream resolver.Resolver
	switch cfg.DNS.Mode {
	case "forward":
		upstream = &resolver.Forwarder{Upstreams: cfg.DNS.Upstreams}
	case "recursive":
		upstream = &resolver.Recursive{IPv6: cfg.DNS.RecursiveIPv6}
	case "hybrid": // recursive first, forwarders if it fails
		upstream = resolver.Hybrid{Primary: &resolver.Recursive{IPv6: cfg.DNS.RecursiveIPv6}, Fallback: &resolver.Forwarder{Upstreams: cfg.DNS.Upstreams}}
	}
	if cfg.DNS.DNSSEC {
		upstream = &resolver.Validator{Inner: upstream}
	}
	cond := &localdns.Conditional{Default: upstream, BogusPriv: cfg.DNS.BogusPriv}
	reloadLocal := func() {
		zs, err := zone.Reload(ctx0, gdb, cfg.DNS.HostsFiles)
		if err != nil {
			log.Error("local records reload failed; keeping previous", "err", err)
		} else {
			log.Info("local records loaded", "names", zs.Names, "records", zs.Records,
				"hosts_entries", zs.HostsEntries, "invalid", zs.Invalid)
		}
		n, bad, err := cond.Reload(ctx0, gdb)
		if err != nil {
			log.Error("conditional forwarding reload failed; keeping previous", "err", err)
		} else {
			log.Info("conditional forwarding loaded", "rules", n, "invalid", bad)
		}
	}
	reload()
	reloadLocal()
	ql := querylog.New(qdb)
	defer ql.Close()
	h := &server.Handler{
		Queries:  ql,
		Resolver: cond,
		Local:    zone,
		Cache: cache.New(cache.Config{
			Size: cfg.DNS.Cache.Size, MinTTL: time.Duration(cfg.DNS.Cache.MinTTL), MaxTTL: time.Duration(cfg.DNS.Cache.MaxTTL),
		}),
		Filter: flt,
		Block:  blocker(cfg),
		Log:    log,
	}
	srv := server.New(h, log)
	for _, addr := range cfg.DNS.Listen {
		if _, err := srv.Listen(addr); err != nil {
			return err
		}
	}

	var tlsCert atomic.Pointer[tls.Certificate]
	loadCert := func() error { // re-run on SIGHUP so renewed certs apply without a restart
		c, err := tls.LoadX509KeyPair(cfg.TLS.Cert, cfg.TLS.Key)
		if err != nil {
			return err
		}
		tlsCert.Store(&c)
		return nil
	}
	if cfg.TLS.DoT != "" || cfg.TLS.DoH != "" {
		if err := loadCert(); err != nil {
			return fmt.Errorf("tls: %w", err)
		}
		tc := &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return tlsCert.Load(), nil },
		}
		if cfg.TLS.DoT != "" {
			if _, err := srv.ListenDoT(cfg.TLS.DoT, tc); err != nil {
				return err
			}
		}
		if cfg.TLS.DoH != "" {
			if _, err := srv.ListenDoH(cfg.TLS.DoH, tc); err != nil {
				return err
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	reloadAll := func() { reload(); reloadLocal() }
	if cfg.API.Listen != "" {
		api := &api.API{Gravity: gdb, Queries: qdb, Filter: flt, Reload: reloadAll, Token: cfg.API.Token}
		hs := &http.Server{Addr: cfg.API.Listen, Handler: api.Handler()}
		ln, err := net.Listen("tcp", cfg.API.Listen)
		if err != nil {
			return fmt.Errorf("api listen: %w", err)
		}
		go hs.Serve(ln)
		go func() { <-ctx.Done(); hs.Close() }()
		log.Info("api listening", "addr", ln.Addr().String(), "auth", cfg.API.Token != "")
	}
	go func() { // prune the query log hourly
		for {
			if n, err := querylog.Prune(ctx, qdb, time.Duration(cfg.Storage.Retention)); err != nil && ctx.Err() == nil {
				log.Error("query log prune failed", "err", err)
			} else if n > 0 {
				log.Info("pruned query log", "rows", n)
			}
			select {
			case <-time.After(time.Hour):
			case <-ctx.Done():
				return
			}
		}
	}()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-hup:
				reload()
				reloadLocal()
				if cfg.TLS.DoT != "" || cfg.TLS.DoH != "" {
					if err := loadCert(); err != nil {
						log.Error("tls reload failed; keeping previous certificate", "err", err)
					}
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	log.Info("holed started", "upstreams", cfg.DNS.Upstreams)
	err = srv.Serve(ctx)
	log.Info("shutting down")
	return err
}

func blocker(cfg config.Config) server.Blocker {
	b := server.Blocker{Mode: cfg.Blocking.Mode}
	b.IPv4, _ = netip.ParseAddr(cfg.Blocking.IPv4)
	b.IPv6, _ = netip.ParseAddr(cfg.Blocking.IPv6)
	return b
}
