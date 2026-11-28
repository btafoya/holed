// Command holed is a DNS sinkhole (Pi-hole-style) with no dnsmasq dependency.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/config"
	"github.com/btafoya/holed/internal/filter"
	"github.com/btafoya/holed/internal/gravity"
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
	reload()
	if cfg.DNS.Mode != "forward" {
		return fmt.Errorf("dns.mode %q not implemented yet (only \"forward\")", cfg.DNS.Mode)
	}
	h := &server.Handler{
		Resolver: &resolver.Forwarder{Upstreams: cfg.DNS.Upstreams},
		Cache: cache.New(cache.Config{
			Size: cfg.DNS.Cache.Size, MinTTL: cfg.DNS.Cache.MinTTL, MaxTTL: cfg.DNS.Cache.MaxTTL,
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-hup:
				reload()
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
