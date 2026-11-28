package gravity

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const maxListBytes = 512 << 20

// Fetcher opens blocklist sources: http(s) URLs, file:// URLs or local paths.
type Fetcher struct {
	Client *http.Client
}

func (f *Fetcher) client() *http.Client {
	if f != nil && f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 2 * time.Minute}
}

func (f *Fetcher) Open(ctx context.Context, address string) (io.ReadCloser, error) {
	switch {
	case strings.HasPrefix(address, "http://"), strings.HasPrefix(address, "https://"):
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "holed-gravity")
		resp, err := f.client().Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("http status %s", resp.Status)
		}
		return limited{io.LimitReader(resp.Body, maxListBytes), resp.Body}, nil
	case strings.HasPrefix(address, "file://"):
		return os.Open(strings.TrimPrefix(address, "file://"))
	default:
		return os.Open(address)
	}
}

type limited struct {
	io.Reader
	io.Closer
}
