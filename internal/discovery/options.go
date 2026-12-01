package discovery

import (
	"context"
	"time"

	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

type Options struct {
	Dialer            remote.Dialer     // Dialer for all connections (default: DirectDialer)
	ProxyScope        string            // ProxyScope context for isolation
	SavedTargets      []target.Endpoint // Saved discovery endpoints, retaining their ports
	SavedTargetPorts  []int             // Optional port override for saved discovery addresses
	Include           []string
	Exclude           []string
	Ports             []int
	Concurrency       int
	Context           context.Context       // Context for cancellation and timeout control
	OnDiscovery       func(Event)           // Callback after a discovered host commits
	OnScanProgress    func(done, found int) // Optional discovery progress sink (scans completed, SSH services found)
	HoneypotAuthProbe bool                  // Probe for honeypots with a dummy cred (heavier penalty, off by default)
	ConnectTimeout    time.Duration         // TCP connection timeout (default: 2s)
	ReadTimeout       time.Duration         // Banner/data read timeout (default: 3s)
	SSHTimeout        time.Duration         // SSH handshake timeout (default: 5s)
	MaxRate           int                   // Maximum outgoing connections per second (0 for unlimited)
	MaxTargets        int                   // Maximum unique hosts expanded from include patterns
	Randomize         bool                  // Shuffle hosts before scanning to evade sequential detection
}

// ApplyDefaults fills zero-valued options with their defaults.
func (o *Options) ApplyDefaults() {
	if o.ConnectTimeout == 0 {
		o.ConnectTimeout = 2 * time.Second
	}
	if o.ReadTimeout == 0 {
		o.ReadTimeout = 3 * time.Second
	}
	if o.SSHTimeout == 0 {
		o.SSHTimeout = 5 * time.Second
	}
	if o.MaxTargets == 0 {
		o.MaxTargets = target.DefaultMaxEnumeratedHosts
	}
	o.ProxyScope = target.NormalizeScopeID(o.ProxyScope)
	if o.Concurrency == 0 {
		o.Concurrency = 10
	}
	if o.Dialer == nil {
		o.Dialer = remote.NewDirectDialer()
	}
	if o.Context == nil {
		o.Context = context.Background()
	}
}
