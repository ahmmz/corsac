// Package importer processes credential sources and persists accepted entries.
package importer

import (
	"context"
	"errors"

	"github.com/ahmmz/corsac/internal/store"
)

// Import processes sources and commits accepted credentials together.
// File problems are recorded without aborting. Database errors and cancellation
// roll back all writes and return an empty result. opts.Database remains the
// shared read handle, while only persistence uses the transaction-scoped handle.
func Import(ctx context.Context, db *store.DB, paths []string, opts Options) (Result, error) {
	result := Result{
		Sources: append([]string(nil), paths...),
		User:    opts.DefaultUser,
	}
	err := db.WithTx(ctx, func(tx *store.DB) error {
		var databaseErr error
		processPaths(ctx, paths, opts, func(match Match) {
			if databaseErr != nil {
				return
			}
			if match.IsMalformed {
				result.reject(match, match.Error)
				return
			}
			if match.IsEncrypted {
				result.reject(match, errors.New("encrypted SSH key needs a passphrase"))
				return
			}
			if match.Error != nil {
				result.fail(match)
				return
			}

			status, addErr := tx.AddCredential(match.Credential)
			if addErr != nil {
				databaseErr = addErr
				return
			}
			result.addCredentialResult(match, status)
		})
		return errors.Join(databaseErr, ctx.Err())
	})
	if err != nil {
		return Result{}, err
	}
	return result, nil
}

type TypeCounts struct {
	SSHKeys   int
	Passwords int
}

func (c *TypeCounts) add(kind Kind) {
	switch kind {
	case KindSSHKey:
		c.SSHKeys++
	case KindPassword:
		c.Passwords++
	}
}

func (c TypeCounts) Total() int {
	return c.SSHKeys + c.Passwords
}

type Item struct {
	Path        string
	User        string
	Fingerprint string
	Kind        Kind
	Status      string
}

type Issue struct {
	Path   string
	Kind   Kind
	Reason string
}

type Result struct {
	Sources   []string
	User      string
	Added     TypeCounts
	Updated   TypeCounts
	Unchanged TypeCounts
	Rejected  []Issue
	Failed    []Issue
	Items     []Item
}

func (r *Result) addCredentialResult(match Match, status string) {
	switch status {
	case "added":
		r.Added.add(match.Kind)
	case "updated":
		r.Updated.add(match.Kind)
	default:
		status = "unchanged"
		r.Unchanged.add(match.Kind)
	}

	fingerprint := ""
	if match.KeyDetails != nil {
		fingerprint = match.KeyDetails.Fingerprint
	}
	r.Items = append(r.Items, Item{
		Path:        match.Path,
		User:        match.Credential.User,
		Fingerprint: fingerprint,
		Kind:        match.Kind,
		Status:      status,
	})
}

func (r *Result) reject(match Match, err error) {
	r.Rejected = append(r.Rejected, newCredentialImportIssue(match, err))
}

func (r *Result) fail(match Match) {
	r.Failed = append(r.Failed, newCredentialImportIssue(match, match.Error))
}

func newCredentialImportIssue(match Match, err error) Issue {
	reason := "unknown error"
	if err != nil {
		reason = err.Error()
	}
	return Issue{Path: match.Path, Kind: match.Kind, Reason: reason}
}
