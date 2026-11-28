// Package resolver defines the interface shared by the forwarder and (later)
// the built-in recursive resolver.
package resolver

import (
	"context"

	"github.com/miekg/dns"
)

// Resolver answers a DNS query. Implementations must not modify q.
type Resolver interface {
	Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, error)
}
