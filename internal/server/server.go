package server

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"

	"github.com/miekg/dns"
)

// Server runs UDP and TCP DNS listeners sharing one handler.
type Server struct {
	handler dns.Handler
	log     *slog.Logger
	srvs    []*dns.Server
	https   []*http.Server // DoH
	httpLns []net.Listener
}

func New(h dns.Handler, log *slog.Logger) *Server {
	return &Server{handler: h, log: log}
}

// Listen binds UDP and TCP on addr and returns the bound address. If the
// port is 0, TCP reuses the port chosen for UDP.
func (s *Server) Listen(addr string) (net.Addr, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %s: %w", addr, err)
	}
	tcpAddr := addr
	if host, port, _ := net.SplitHostPort(addr); port == "0" {
		_, p, _ := net.SplitHostPort(pc.LocalAddr().String())
		tcpAddr = net.JoinHostPort(host, p)
	}
	ln, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("listen tcp %s: %w", tcpAddr, err)
	}
	s.srvs = append(s.srvs,
		&dns.Server{PacketConn: pc, Handler: s.handler},
		&dns.Server{Listener: ln, Handler: s.handler},
	)
	if s.log != nil {
		s.log.Info("dns listening", "addr", pc.LocalAddr().String())
	}
	return pc.LocalAddr(), nil
}

// Serve runs all listeners until ctx is cancelled or one fails.
func (s *Server) Serve(ctx context.Context) error {
	var started sync.WaitGroup
	errc := make(chan error, len(s.srvs)+len(s.https))
	var done sync.WaitGroup
	for i, hs := range s.https {
		done.Add(1)
		go func() {
			defer done.Done()
			if err := hs.Serve(s.httpLns[i]); err != nil && err != http.ErrServerClosed {
				errc <- err
			}
		}()
	}
	for _, srv := range s.srvs {
		started.Add(1)
		var once sync.Once
		srv.NotifyStartedFunc = func() { once.Do(started.Done) }
		done.Add(1)
		go func(srv *dns.Server) {
			defer done.Done()
			if err := srv.ActivateAndServe(); err != nil {
				once.Do(started.Done) // unblock the start barrier on failure
				errc <- err
			}
		}(srv)
	}
	started.Wait()

	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	for _, srv := range s.srvs {
		_ = srv.Shutdown()
	}
	for _, hs := range s.https {
		_ = hs.Close()
	}
	done.Wait()
	return err
}
