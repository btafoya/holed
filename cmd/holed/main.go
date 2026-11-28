// Command holed is a DNS sinkhole (Pi-hole-style) with no dnsmasq dependency.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/btafoya/holed/internal/config"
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

	log.Info("holed started (DNS server not yet implemented: Phase 1)",
		"gravity_db", cfg.Storage.GravityDB, "queries_db", cfg.Storage.QueriesDB)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Info("shutting down")
	return nil
}
