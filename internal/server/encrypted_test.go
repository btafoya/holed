package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/btafoya/holed/internal/cache"
	"github.com/btafoya/holed/internal/resolver"
)

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestDoTAndDoH(t *testing.T) {
	up, _ := startUpstream(t)
	h := &Handler{
		Resolver: &resolver.Forwarder{Upstreams: []string{up}, Timeout: time.Second},
		Cache:    cache.New(cache.Config{Size: 10}),
	}
	s := New(h, nil)
	cfg := &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}}
	dot, err := s.ListenDoT("127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	doh, err := s.ListenDoH("127.0.0.1:0", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	q := new(dns.Msg)
	q.SetQuestion("secure.example.", dns.TypeA)

	r, _, err := (&dns.Client{Net: "tcp-tls", Timeout: 2 * time.Second, TLSConfig: &tls.Config{InsecureSkipVerify: true}}).Exchange(q, dot.String())
	if err != nil || len(r.Answer) != 1 {
		t.Fatalf("dot: %v %v", r, err)
	}

	wire, _ := q.Pack()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	base := "https://" + doh.String() + "/dns-query"
	for name, do := range map[string]func() (*http.Response, error){
		"POST": func() (*http.Response, error) { return hc.Post(base, "application/dns-message", bytes.NewReader(wire)) },
		"GET": func() (*http.Response, error) {
			return hc.Get(base + "?dns=" + base64.RawURLEncoding.EncodeToString(wire))
		},
	} {
		resp, err := do()
		if err != nil {
			t.Fatalf("doh %s: %v", name, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		m := new(dns.Msg)
		if resp.StatusCode != 200 || m.Unpack(b) != nil || len(m.Answer) != 1 {
			t.Fatalf("doh %s: status %d answer %v", name, resp.StatusCode, m)
		}
	}
}
