package spray

import (
	"context"
	"time"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/target"
)

type Options struct {
	Dialer             remote.Dialer // Dialer for all connections (default: DirectDialer)
	ProxyScope         string        // ProxyScope context for isolation
	Include            []string
	Exclude            []string
	Concurrency        int
	Context            context.Context         // Context for cancellation and timeout control
	OnAuthSuccess      func(credential.Access) // Callback after a successful authentication result commits
	OnAttemptError     func(AttemptError)      // Callback after a credential test error commits
	OnProgress         func(Progress)          // Called on cooldown ticks and committed batches
	StopOnFirstSuccess bool                    // Stop at first working cred. When false, keep testing for root or sudo
	SprayHoneypots     bool                    // Spray honeypots for credentials (default: false)
	SprayAll           bool                    // Re-test every credential, including done hosts and logged results
	KeyFilter          string                  // Restrict scan to credentials matching this key fingerprint
	UserFilter         string                  // Restrict scan to credentials matching this username
	SourceFilter       string                  // Restrict scan to credentials matching this source host
	CredFilters        []credential.Entry      // Restrict scan to these exact credentials
	AuthTimeout        time.Duration           // SSH authentication timeout (default: 5s)
	MaxRate            int                     // Maximum outgoing connections per second (0 for unlimited)
	MaxTargets         int                     // Maximum unique hosts expanded from include patterns
	Delay              time.Duration           // Delay between authentication attempts on the same host
	Randomize          bool                    // Shuffle hosts before scanning to evade sequential detection
}

// ApplyDefaults fills zero-valued options with their defaults.
func (o *Options) ApplyDefaults() {
	if o.AuthTimeout == 0 {
		o.AuthTimeout = 5 * time.Second
	}
	if o.Delay == 0 {
		o.Delay = 100 * time.Millisecond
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
