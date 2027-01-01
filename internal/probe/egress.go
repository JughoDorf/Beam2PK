package probe

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// No user-provided URL, no fallback proxy, no persistent storage. This host
// is pinned only for checks originating on the panel loopback listener.
const egressHost = "api.ipify.org"
const egressURL = "https://" + egressHost + "/"

type EgressSample struct {
	Direct   string `json:"direct,omitempty"`
	Via      string `json:"via,omitempty"`
	DirectAt int64  `json:"directAt,omitempty"`
	ViaAt    int64  `json:"viaAt,omitempty"`
}

func parseEgress(body io.Reader) string {
	raw, e := io.ReadAll(io.LimitReader(body, 65))
	if e != nil || len(raw) > 64 {
		return ""
	}
	ip, e := netip.ParseAddr(strings.TrimSpace(string(raw)))
	if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || bypassedNetwork(netip.PrefixFrom(ip, 32)) {
		return ""
	}
	for _, s := range []string{"192.0.2.0/24", "203.0.113.0/24", "198.51.100.0/24", "192.0.0.0/24"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return ""
		}
	}
	return ip.String()
}

func (s *localSession) Egress(ctx context.Context) EgressSample {
	r := s.runner
	var out EgressSample
	if !r.Gateway || r.LocalOnly || r.healthProxy == nil || !s.egressPin || !s.Alive() || r.phoneTUN == r.scopedTProxy {
		return out
	}
	get := func(proxy *url.URL) string {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, egressURL, nil)
		if e != nil {
			return ""
		}
		req.Header.Set("User-Agent", "Beam2PK")
		res, e := r.probeClient(proxy).Do(req)
		if e != nil {
			return ""
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return ""
		}
		return parseEgress(res.Body)
	}
	if out.Direct = get(nil); out.Direct != "" {
		out.DirectAt = time.Now().Unix()
	}
	if s.Alive() {
		if out.Via = get(r.healthProxy); out.Via != "" {
			out.ViaAt = time.Now().Unix()
		}
	}
	if !s.Alive() || ctx.Err() != nil {
		return EgressSample{}
	}
	return out
}
