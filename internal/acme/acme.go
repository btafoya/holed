// Package acme keeps a Let's Encrypt certificate current using the DNS-01
// challenge through Cloudflare. The account key and certificate live in Dir.
package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"

	"github.com/btafoya/holed/internal/config"
)

const (
	renewBefore = 30 * 24 * time.Hour
	checkEvery  = 12 * time.Hour
	retryAfter  = time.Hour // ponytail: fixed retry; LE allows 5 failed validations/hour
)

// needsRenewal reports whether c is missing, covers the wrong names, or is
// within renewBefore of expiry.
func needsRenewal(c *x509.Certificate, domains []string, now time.Time) bool {
	if c == nil || !now.Add(renewBefore).Before(c.NotAfter) {
		return true
	}
	for _, d := range domains {
		if c.VerifyHostname(d) != nil {
			return true
		}
	}
	return false
}

type account struct {
	key crypto.PrivateKey
	reg *registration.Resource
	cfg config.ACME
}

func (a *account) GetEmail() string                        { return a.cfg.Email }
func (a *account) GetRegistration() *registration.Resource { return a.reg }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.key }

// Run obtains a certificate if needed and renews it before expiry, calling set
// with each new one. It returns when ctx is done.
func Run(ctx context.Context, cfg config.ACME, set func(*tls.Certificate), log *slog.Logger) {
	for {
		wait := step(cfg, set, log)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
	}
}

func step(cfg config.ACME, set func(*tls.Certificate), log *slog.Logger) time.Duration {
	if cfg.Staging { // own account and cert, so turning staging off issues a real one
		cfg.Dir = filepath.Join(cfg.Dir, "staging")
	}
	certFile, keyFile := filepath.Join(cfg.Dir, "cert.pem"), filepath.Join(cfg.Dir, "key.pem")
	var leaf *x509.Certificate
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		leaf, _ = x509.ParseCertificate(c.Certificate[0])
		if !needsRenewal(leaf, cfg.Domains, time.Now()) {
			set(&c)
			log.Info("acme certificate valid", "domains", cfg.Domains, "expires", leaf.NotAfter.Format(time.DateOnly))
			return checkEvery
		}
		if time.Now().Before(leaf.NotAfter) {
			set(&c) // keep serving the old one while renewing
		}
	}
	if err := obtain(cfg, certFile, keyFile); err != nil {
		log.Error("acme obtain failed", "domains", cfg.Domains, "err", err, "retry", retryAfter)
		return retryAfter
	}
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Error("acme load", "err", err)
		return retryAfter
	}
	set(&c)
	log.Info("acme certificate obtained", "domains", cfg.Domains)
	return checkEvery
}

func obtain(cfg config.ACME, certFile, keyFile string) error {
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return err
	}
	key, err := accountKey(filepath.Join(cfg.Dir, "account.key"))
	if err != nil {
		return err
	}
	acct := &account{key: key, cfg: cfg}
	lc := lego.NewConfig(acct)
	lc.Certificate.KeyType = certcrypto.EC256
	if cfg.Staging {
		lc.CADirURL = lego.LEDirectoryStaging
	}
	client, err := lego.NewClient(lc)
	if err != nil {
		return err
	}
	pc := cloudflare.NewDefaultConfig()
	pc.AuthToken, pc.ZoneToken = cfg.Token, cfg.Token
	prov, err := cloudflare.NewDNSProviderConfig(pc)
	if err != nil {
		return err
	}
	if err := client.Challenge.SetDNS01Provider(prov, dns01.AddRecursiveNameservers(cfg.Resolvers)); err != nil {
		return err
	}
	if acct.reg, err = client.Registration.ResolveAccountByKey(); err != nil {
		if acct.reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true}); err != nil {
			return fmt.Errorf("register: %w", err)
		}
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: cfg.Domains, Bundle: true})
	if err != nil {
		return err
	}
	// Write key first: a crash between the two leaves a mismatched pair that
	// LoadX509KeyPair rejects, so the next step simply re-obtains.
	if err := os.WriteFile(keyFile, res.PrivateKey, 0o600); err != nil {
		return err
	}
	return os.WriteFile(certFile, res.Certificate, 0o600)
}

func accountKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, errors.New("acme: bad account.key")
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}
