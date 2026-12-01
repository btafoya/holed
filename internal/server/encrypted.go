package server

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/miekg/dns"
)

// ListenDoT binds a DNS-over-TLS listener on addr.
func (s *Server) ListenDoT(addr string, cfg *tls.Config) (net.Addr, error) {
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("listen dot %s: %w", addr, err)
	}
	s.srvs = append(s.srvs, &dns.Server{Listener: ln, Net: "tcp-tls", Handler: s.handler})
	return ln.Addr(), nil
}

// ListenDoH binds a DNS-over-HTTPS listener (RFC 8484) serving /dns-query.
// A non-nil web handler (the UI and API) is served on every other path.
func (s *Server) ListenDoH(addr string, cfg *tls.Config, web http.Handler) (net.Addr, error) {
	ln, err := tls.Listen("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("listen doh %s: %w", addr, err)
	}
	mux := http.NewServeMux()
	mux.Handle("/dns-query", DoHHandler(s.handler))
	if web != nil {
		mux.Handle("/", web)
	}
	hs := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	s.https = append(s.https, hs)
	s.httpLns = append(s.httpLns, ln)
	return ln.Addr(), nil
}

// DoHHandler adapts a dns.Handler to the RFC 8484 GET/POST wire format.
func DoHHandler(h dns.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var wire []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
				return
			}
			wire, err = io.ReadAll(io.LimitReader(r.Body, 65536))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		q := new(dns.Msg)
		if err != nil || q.Unpack(wire) != nil {
			http.Error(w, "bad dns message", http.StatusBadRequest)
			return
		}
		rw := &dohWriter{remote: remoteTCP(r.RemoteAddr)}
		h.ServeDNS(rw, q)
		if rw.msg == nil {
			http.Error(w, "no response", http.StatusInternalServerError)
			return
		}
		out, err := rw.msg.Pack()
		if err != nil {
			http.Error(w, "pack failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	})
}

func remoteTCP(s string) net.Addr {
	if a, err := net.ResolveTCPAddr("tcp", s); err == nil {
		return a
	}
	return &net.TCPAddr{}
}

// dohWriter captures the handler's reply. It reports a TCP remote address,
// so the handler does not apply UDP truncation.
type dohWriter struct {
	dns.ResponseWriter // unused methods panic; the handler only needs the ones below
	remote             net.Addr
	msg                *dns.Msg
}

func (w *dohWriter) RemoteAddr() net.Addr        { return w.remote }
func (w *dohWriter) WriteMsg(m *dns.Msg) error   { w.msg = m; return nil }
func (w *dohWriter) Write(b []byte) (int, error) { return 0, fmt.Errorf("unsupported") }
