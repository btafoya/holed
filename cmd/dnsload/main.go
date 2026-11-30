// Command dnsload is a load generator and stub upstream for testing holed.
//
//	dnsload stub -listen 127.0.0.1:15399
//	dnsload run  -server 127.0.0.1:15300 -rates 1000,5000,20000 -step 8s
package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: dnsload stub|run [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "stub":
		err = stub(os.Args[2:])
	case "run":
		err = run(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsload:", err)
		os.Exit(1)
	}
}

// stub answers every A query with 192.0.2.1 (TTL 300) and everything else
// with an empty NOERROR, so holed's miss path needs no internet.
func stub(args []string) error {
	fs := flag.NewFlagSet("stub", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:15399", "udp+tcp address")
	fs.Parse(args)
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		if len(q.Question) == 1 && q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 1)}}
		}
		w.WriteMsg(m)
	})
	errc := make(chan error, runtime.NumCPU()+1)
	for range max(1, runtime.NumCPU()/2) { // SO_REUSEPORT readers share the load
		go func() { errc <- (&dns.Server{Addr: *listen, Net: "udp", Handler: h, ReusePort: true}).ListenAndServe() }()
	}
	go func() { errc <- (&dns.Server{Addr: *listen, Net: "tcp", Handler: h}).ListenAndServe() }()
	return <-errc
}

type mix struct {
	hot, miss, blocked int // weights
	hotN               int
	blockedNames       []string
}

func (m mix) name(r *rand.Rand) string {
	n := r.IntN(m.hot + m.miss + m.blocked)
	switch {
	case n < m.hot || (n >= m.hot+m.miss && len(m.blockedNames) == 0):
		return fmt.Sprintf("hot%d.load.test.", r.IntN(m.hotN))
	case n < m.hot+m.miss:
		return fmt.Sprintf("u%x.miss.load.test.", r.Uint64())
	}
	return m.blockedNames[r.IntN(len(m.blockedNames))] + "."
}

type worker struct {
	conn     *net.UDPConn
	sent     [65536]atomic.Int64 // send time (ns) by DNS id, 0 once answered
	nsent    int64
	nrecv    atomic.Int64
	servfail atomic.Int64
	lat      []float64 // ms, owned by the receiver goroutine
	recvDone chan struct{}
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	server := fs.String("server", "127.0.0.1:15300", "holed address")
	rates := fs.String("rates", "1000,2500,5000,10000,20000,35000,50000", "comma-separated target qps, one step each")
	step := fs.Duration("step", 8*time.Second, "duration of each step")
	workers := fs.Int("workers", 64, "sockets/goroutines")
	mixF := fs.String("mix", "70,20,10", "hot(cache hit),miss(unique),blocked weights")
	blockedFile := fs.String("blocked", "", "file of blocked domains, one per line")
	hotN := fs.Int("hot", 1000, "distinct hot names")
	pid := fs.Int("pid", 0, "holed pid, to report RSS")
	grace := fs.Duration("grace", time.Second, "wait for late replies after each step")
	fs.Parse(args)

	var m mix
	if _, err := fmt.Sscanf(*mixF, "%d,%d,%d", &m.hot, &m.miss, &m.blocked); err != nil || m.hot+m.miss+m.blocked <= 0 {
		return fmt.Errorf("bad -mix %q", *mixF)
	}
	m.hotN = max(1, *hotN)
	if *blockedFile != "" {
		f, err := os.Open(*blockedFile)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if s := strings.TrimSpace(sc.Text()); s != "" {
				m.blockedNames = append(m.blockedNames, s)
			}
		}
		f.Close()
	}

	// Warm the hot names so "hot" queries really are cache hits.
	if err := warm(*server, m.hotN); err != nil {
		return err
	}

	fmt.Printf("%8s %9s %9s %7s %8s %8s %8s %8s %8s %8s\n", "target", "sent/s", "recv/s", "loss%", "servfail", "p50ms", "p95ms", "p99ms", "maxms", "rssMB")
	for _, rs := range strings.Split(*rates, ",") {
		rate, err := strconv.Atoi(strings.TrimSpace(rs))
		if err != nil || rate <= 0 {
			return fmt.Errorf("bad rate %q", rs)
		}
		if err := runStep(*server, rate, *step, *grace, *workers, m, *pid); err != nil {
			return err
		}
	}
	return nil
}

func warm(server string, n int) error {
	c := &dns.Client{Timeout: 2 * time.Second}
	for i := range n {
		q := new(dns.Msg)
		q.SetQuestion(fmt.Sprintf("hot%d.load.test.", i), dns.TypeA)
		if _, _, err := c.Exchange(q, server); err != nil {
			return fmt.Errorf("warm-up query failed (is holed up at %s?): %w", server, err)
		}
	}
	return nil
}

func runStep(server string, rate int, dur, grace time.Duration, nw int, m mix, pid int) error {
	addr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		return err
	}
	ws := make([]*worker, nw)
	for i := range ws {
		c, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			return err
		}
		c.SetReadBuffer(1 << 20)
		ws[i] = &worker{conn: c, recvDone: make(chan struct{})}
		go ws[i].receive()
	}
	interval := time.Duration(float64(time.Second) * float64(nw) / float64(rate))
	end := time.Now().Add(dur)
	var wg sync.WaitGroup
	for i, w := range ws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(i)+1, uint64(time.Now().UnixNano())))
			next := time.Now().Add(time.Duration(r.Int64N(int64(interval)))) // spread phases
			var id uint16
			q := new(dns.Msg)
			for next.Before(end) {
				if d := time.Until(next); d > 0 {
					time.Sleep(d)
				}
				next = next.Add(interval)
				id++
				q.SetQuestion(m.name(r), dns.TypeA)
				q.Id = id
				buf, err := q.Pack()
				if err != nil {
					continue
				}
				w.sent[id].Store(time.Now().UnixNano())
				if _, err := w.conn.Write(buf); err == nil {
					w.nsent++
				}
			}
		}()
	}
	wg.Wait()
	for _, w := range ws {
		w.conn.SetReadDeadline(time.Now().Add(grace))
	}
	var sent, recv, sf int64
	var lat []float64
	for _, w := range ws {
		<-w.recvDone
		w.conn.Close()
		sent += w.nsent
		recv += w.nrecv.Load()
		sf += w.servfail.Load()
		lat = append(lat, w.lat...)
	}
	slices.Sort(lat)
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return lat[min(len(lat)-1, int(p*float64(len(lat))))]
	}
	loss := 0.0
	if sent > 0 {
		loss = 100 * float64(sent-recv) / float64(sent)
	}
	secs := dur.Seconds()
	fmt.Printf("%8d %9.0f %9.0f %7.2f %8d %8.2f %8.2f %8.2f %8.2f %8s\n", rate, float64(sent)/secs, float64(recv)/secs, loss, sf,
		pct(.50), pct(.95), pct(.99), pct(1), rssMB(pid))
	return nil
}

func (w *worker) receive() {
	defer close(w.recvDone)
	buf := make([]byte, 4096)
	for {
		n, err := w.conn.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return
			}
			if n == 0 {
				return
			}
		}
		if n < 4 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[:2])
		t0 := w.sent[id].Swap(0)
		if t0 == 0 {
			continue
		}
		w.nrecv.Add(1)
		if buf[3]&0x0f == dns.RcodeServerFailure {
			w.servfail.Add(1)
		}
		w.lat = append(w.lat, float64(time.Now().UnixNano()-t0)/1e6)
	}
}

func rssMB(pid int) string {
	if pid <= 0 {
		return "-"
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return "-"
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return "-"
	}
	pages, _ := strconv.Atoi(f[1])
	return fmt.Sprintf("%.0f", float64(pages*os.Getpagesize())/1048576)
}
