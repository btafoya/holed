// Command holed is a DNS sinkhole (Pi-hole-style) with no dnsmasq dependency.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/config"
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
	qdb, err := store.OpenQueries(cfg.Storage.QueriesDB)
	if err != nil {
		return fmt.Errorf("queries db: %w", err)
	}
	defer qdb.Close()

	if cfg.DNS.Mode != "forward" {
		return fmt.Errorf("dns.mode %q not implemented yet (only \"forward\")", cfg.DNS.Mode)
	}
	h := &server.Handler{
		Resolver: &resolver.Forwarder{Upstreams: cfg.DNS.Upstreams},
		Cache: cache.New(cache.Config{
			Size: cfg.DNS.Cache.Size, MinTTL: cfg.DNS.Cache.MinTTL, MaxTTL: cfg.DNS.Cache.MaxTTL,
		}),
		Log: log,
	}
	srv := server.New(h, log)
	for _, addr := range cfg.DNS.Listen {
		if _, err := srv.Listen(addr); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("holed started", "upstreams", cfg.DNS.Upstreams)
	err = srv.Serve(ctx)
	log.Info("shutting down")
	return err
}
