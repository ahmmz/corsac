package collection

import (
	"context"
	"fmt"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/target"
)

// Selection chooses eligible stored hosts before applying address filters.
type Selection struct {
	All     bool
	Failed  bool
	Include []string
	Exclude []string
}

func (s *Service) Targets(ctx context.Context, scope string, selection Selection) ([]credential.Access, error) {
	var targets []credential.Access
	var err error
	switch {
	case selection.Failed:
		targets, err = s.ds.DB.GetFailedCollectionTargets(scope)
	case selection.All:
		targets, err = s.ds.DB.GetCollectionTargets(scope)
	default:
		targets, err = s.ds.DB.GetPendingCollectionTargets(scope)
	}
	if err != nil {
		return nil, fmt.Errorf("load collection targets: %w", err)
	}
	return FilterTargets(ctx, targets, selection.Include, selection.Exclude)
}

// FilterTargets filters existing credential candidates by host address.
// It preserves endpoint, routing scope, selected account, and candidate order.
func FilterTargets(ctx context.Context, targets []credential.Access, include, exclude []string) ([]credential.Access, error) {
	if len(include) == 0 && len(exclude) == 0 {
		return targets, nil
	}
	knownHosts := make([]string, 0, len(targets))
	for _, h := range targets {
		endpoint, err := target.Parse(h.Address, h.ProxyScope)
		if err != nil {
			return nil, fmt.Errorf("parse collection target %q: %w", h.Address, err)
		}
		knownHosts = append(knownHosts, endpoint.Address)
	}
	selected, err := target.SelectKnownHosts(ctx, include, exclude, target.DefaultMaxEnumeratedHosts, knownHosts)
	if err != nil {
		return nil, fmt.Errorf("select included collection targets: %w", err)
	}
	filtered := []credential.Access{}
	for i, h := range targets {
		if selected[knownHosts[i]] {
			filtered = append(filtered, h)
		}
	}
	return filtered, nil
}
