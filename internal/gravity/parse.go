// Package gravity downloads blocklists, parses them, stores them in
// gravity.db and builds the in-memory matcher used at query time.
package gravity

import (
	"bufio"
	"io"
	"net"
	"strings"
)

// ignoredHosts are local names that appear in hosts-format lists and must
// never be blocked.
var ignoredHosts = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "local": true,
	"broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true,
	"ip6-localnet": true, "ip6-mcastprefix": true, "ip6-allnodes": true,
	"ip6-allrouters": true, "ip6-allhosts": true, "0.0.0.0": true,
}

// Parse reads a blocklist and calls emit for each valid, normalised domain
// (lowercase, no trailing dot). It understands hosts files, plain domain
// lists and Adblock-style "||domain^" rules. It returns the number of valid
// and invalid entries seen; duplicates are not removed here.
func Parse(r io.Reader, emit func(domain string)) (valid, invalid int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '!' || line[0] == '[' || strings.HasPrefix(line, "@@") {
			continue
		}
		var cands []string
		switch {
		case strings.HasPrefix(line, "||"):
			d, ok := parseABP(line[2:])
			if !ok {
				invalid++
				continue
			}
			cands = []string{d}
		default:
			f := strings.Fields(line)
			if net.ParseIP(f[0]) != nil && len(f) >= 2 {
				cands = f[1:] // hosts format
			} else if len(f) == 1 {
				cands = f
			} else {
				invalid++
				continue
			}
		}
		for _, c := range cands {
			if ignoredHosts[strings.ToLower(strings.TrimSuffix(c, "."))] {
				continue
			}
			d, ok := normalize(c)
			if !ok {
				invalid++
				continue
			}
			valid++
			emit(d)
		}
	}
	return valid, invalid, sc.Err()
}

// parseABP extracts the domain from the remainder of a "||domain^[$opts]" rule.
func parseABP(s string) (string, bool) {
	i := strings.IndexAny(s, "^$/*|:")
	if i < 0 {
		return s, true
	}
	if s[i] != '^' {
		return "", false
	}
	rest := s[i+1:]
	if rest != "" && rest[0] != '$' {
		return "", false
	}
	return s[:i], true
}

// normalize lowercases and validates a hostname. IP literals, single-label
// names and names with illegal characters are rejected.
func normalize(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) < 3 || len(s) > 253 || net.ParseIP(s) != nil {
		return "", false
	}
	labels := 1
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			n := i - start
			if n == 0 || n > 63 || s[start] == '-' || s[i-1] == '-' {
				return "", false
			}
			if i < len(s) {
				labels++
			}
			start = i + 1
			continue
		}
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	if labels < 2 {
		return "", false
	}
	return s, true
}
