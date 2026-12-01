// Package spray tests queued credentials and records attempt outcomes.
package spray

import (
	"fmt"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/workspace"
)

// Service owns durable credential-test queues and authentication
// attempt execution.
type Service struct {
	ds *workspace.Store
}

func New(ds *workspace.Store) *Service {
	return &Service{ds: ds}
}

// Summary is the service-level result of a credential test run.
type Summary struct {
	Hosts               int   `json:"hosts"`
	Total               int   `json:"total"`
	Accepted            int   `json:"accepted"`
	AcceptedHosts       int   `json:"accepted_hosts"`
	Rejected            int   `json:"rejected"`
	Errors              int   `json:"errors"`
	Pending             int   `json:"pending"`
	PendingHosts        int   `json:"pending_hosts"`
	UnreachableHosts    int   `json:"unreachable_hosts"`
	UnreachableAttempts int   `json:"unreachable_attempts"`
	DurationMs          int64 `json:"duration_ms"`
}

type AttemptError struct {
	Address        string
	User           string
	CredentialType string
	Error          error
}

// Progress reports credential-test progress during the initial penalty cooldown
// and after each committed result batch.
type Progress struct {
	Completed         int
	Total             int
	Succeeded         int
	Failed            int
	Address           string
	CooldownRemaining time.Duration
	CooldownTotal     time.Duration
	Done              bool
}

func (s *Service) updateQueues(sprayHoneypots bool, sprayAll bool, proxyScope string, credFilters []credential.Entry) error {
	queued, err := s.ds.DB.InitHostCredentials(sprayAll, proxyScope, credFilters)
	if err != nil {
		return err
	}
	pendingCount, err := s.ds.DB.GetQueueSize(sprayHoneypots, sprayAll, proxyScope, credFilters)
	if err != nil {
		return err
	}

	log.Debug().Int("new_pairs", queued).Int("pending_pairs", pendingCount).Msg("credential test queue updated")
	return nil
}

// Spray tests queued credentials against their hosts. When retest is false it
// sprays the pending queue, including previously tested hosts when SprayAll is
// set. When retest is true it re-runs only the credentials that previously
// succeeded.
func (s *Service) Spray(retest bool, cfg Options) (Summary, error) {
	var res Summary

	cfg.ApplyDefaults()

	if err := s.updateQueues(cfg.SprayHoneypots, cfg.SprayAll, cfg.ProxyScope, cfg.CredFilters); err != nil {
		return res, fmt.Errorf("failed to update queues: %w", err)
	}

	runLabel := "test"
	var hostCreds []credential.Queued
	var err error
	if retest {
		runLabel = "retest"
		hostCreds, err = s.ds.DB.GetRetestQueue(cfg.ProxyScope)
	} else {
		// SprayAll includes previously tested hosts, including those with root or sudo access.
		hostCreds, err = s.ds.DB.GetQueue(cfg.SprayHoneypots, cfg.SprayAll, cfg.ProxyScope, cfg.CredFilters)
	}
	if err != nil {
		return res, fmt.Errorf("get spray queue: %w", err)
	}

	var targetMap map[string]bool
	if len(cfg.Include) > 0 || len(cfg.Exclude) > 0 {
		knownHosts := make([]string, 0, len(hostCreds))
		for _, hostCredential := range hostCreds {
			endpoint, parseErr := target.Parse(hostCredential.Address, hostCredential.ProxyScope)
			if parseErr != nil {
				return res, fmt.Errorf("invalid queued target: %w", parseErr)
			}
			knownHosts = append(knownHosts, endpoint.Address)
		}
		var expErr error
		targetMap, expErr = target.SelectKnownHosts(cfg.Context, cfg.Include, cfg.Exclude, cfg.MaxTargets, knownHosts)
		if expErr != nil {
			return res, fmt.Errorf("failed to parse include/exclude targets: %w", expErr)
		}
	}

	requestMap := make(map[string]*attemptRequest)
	for _, hc := range hostCreds {
		if targetMap != nil {
			endpoint, parseErr := target.Parse(hc.Address, hc.ProxyScope)
			if parseErr != nil {
				return res, fmt.Errorf("invalid queued target: %w", parseErr)
			}
			if !targetMap[endpoint.Address] {
				continue
			}
		}

		if cfg.UserFilter != "" && !strings.EqualFold(hc.User, cfg.UserFilter) {
			continue
		}
		if cfg.KeyFilter != "" {
			if hc.CredType != "key" {
				continue
			}
			_, fp := credential.DetectType(hc.Secret.Reveal())
			if !strings.Contains(strings.ToLower(fp), strings.ToLower(cfg.KeyFilter)) {
				continue
			}
		}
		if cfg.SourceFilter != "" {
			var matchSource bool
			sourceCreds, err := s.ds.DB.SearchCredentials(hc.User, hc.CredType, cfg.SourceFilter, "")
			if err != nil {
				return res, fmt.Errorf("filter credentials by source: %w", err)
			}
			for _, sc := range sourceCreds {
				if sc.Secret == hc.Secret {
					matchSource = true
					break
				}
			}
			if !matchSource {
				continue
			}
		}
		if len(cfg.CredFilters) > 0 {
			matched := false
			for _, credFilter := range cfg.CredFilters {
				if hc.Secret == credFilter.Secret && hc.User == credFilter.User {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}

		request := requestMap[hc.Address]
		if request == nil {
			request = &attemptRequest{
				address:         hc.Address,
				proxyScope:      hc.ProxyScope,
				hostFingerprint: hc.HostFingerprint,
			}
		}
		request.credentials = append(request.credentials, credential.Entry{
			User:     hc.User,
			Secret:   hc.Secret,
			CredType: hc.CredType,
		})
		requestMap[hc.Address] = request
	}

	var requests []attemptRequest
	var totalCredentials int
	for _, request := range requestMap {
		requests = append(requests, *request)
		totalCredentials += len(request.credentials)
	}

	return executeRequests(s.ds, cfg, requests, totalCredentials, runLabel)
}
