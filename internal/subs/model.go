package subs

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

func ID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("random source unavailable")
	}
	return hex.EncodeToString(b[:])
}

type Source struct {
	XrayJSON bool
	URL      string
	Agent    string
	HWID     string
	OS       string
}

type Profile struct {
	// Set only on a request-local copy after validating the saved catalog.
	Pinned string `json:"-" yaml:"-"`
	// Freshly fetched Xray document for this profile, never serialized or exposed.
	XrayJSON          []byte `json:"-" yaml:"-"`
	Network, Security string
	ID                string
	Name              string
	Country           string
	Members           []int
	Favorite          bool
}

type Node struct {
	// Via is a runtime-only choice. Never accept a chain from imported data.
	Via *Node `json:"-" yaml:"-"`

	Name        string   `yaml:"name"`
	Type        string   `yaml:"type"`
	Host        string   `yaml:"server"`
	Port        int      `yaml:"port"`
	UUID        string   `yaml:"uuid"`
	Network     string   `yaml:"network"`
	UDP         bool     `yaml:"udp"`
	TLS         bool     `yaml:"tls"`
	SNI         string   `yaml:"servername,omitempty"`
	Flow        string   `yaml:"flow,omitempty"`
	Fingerprint string   `yaml:"client-fingerprint,omitempty"`
	ALPN        []string `yaml:"alpn,omitempty"`
	Reality     *Reality `yaml:"reality-opts,omitempty"`
	WS          *WS      `yaml:"ws-opts,omitempty"`
	GRPC        *GRPC    `yaml:"grpc-opts,omitempty"`
}
type Reality struct {
	Key   string `yaml:"public-key"`
	Short string `yaml:"short-id,omitempty"`
}
type WS struct {
	Path    string            `yaml:"path,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`
}
type GRPC struct {
	Service string `yaml:"grpc-service-name,omitempty"`
	// Native Xray routing identity only. Never pass it to Mihomo.
	Binding string `yaml:"-" json:",omitempty"`
}

func (n Node) Security() string {
	if n.Reality != nil {
		return "REALITY"
	}
	if n.TLS {
		return "TLS"
	}
	return "NONE"
}

type Subscription struct {
	UsageKnown bool `json:",omitempty"`
	// One-based position in the selected profile of this exact generation.
	Member int `json:",omitempty"`
	// Keyed by stable node name so provider reuse and reordering are safe.
	// Legacy catalogs omit this map and cannot prove an Xray gRPC binding.
	GRPCBindings                                     map[string]string `json:",omitempty"`
	NativeXray, ProviderRules                        bool
	SplitRU                                          bool
	RelayID                                          string
	Provider                                         string
	ID, Title, Kind, Format, Selected                string
	Source                                           Source
	Used, Total, Expires, Updated, Checked, Interval int64
	Profiles                                         []Profile
	Nodes                                            []Node `json:"-"`
	Skipped, Duplicates                              int
	Access, Notice                                   string
	Disabled, Revoked                                bool
}

func (s *Subscription) Status() string {
	switch {
	case s.Disabled:
		return "disabled"
	case s.Revoked:
		return "revoked"
	case s.Expires > 0 && s.Expires <= time.Now().Unix():
		return "expired"
	case s.Kind == "local":
		return "local"
	case s.Access == "unknown":
		return "unknown"
	default:
		return "unverified"
	}
}
