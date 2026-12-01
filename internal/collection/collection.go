// Package collection runs evidence profiles and records collection outcomes.
package collection

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/config"
	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/transfer"
	"github.com/ahmmz/corsac/internal/workspace"
)

type collectionItemKey struct {
	itemType string
	source   string
}

// ErrAbortOnFailure stops collecting from a host when an item marked
// abort_on_failure fails. The item text names the failed target.
var ErrAbortOnFailure = errors.New("collection aborted: a required item failed")

var errNoMatches = errors.New("no matching paths")

func collectionItemErrorStatus(ctx context.Context, err error) string {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, remote.ErrCommandTimeout) {
		return "timeout"
	}
	if errors.Is(err, errNoMatches) || errors.Is(err, fs.ErrNotExist) {
		return "skipped"
	}
	return "failed"
}

func collectionItemErrorMessage(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errNoMatches):
		return "no matching paths"
	case errors.Is(err, fs.ErrNotExist):
		return "path not found"
	default:
		return err.Error()
	}
}

// Progress reports item-level collection progress for one host.
type Progress struct {
	Host      string
	Completed int
	Total     int
	Item      string
}

// ProfileItemCount returns the number of configured file, directory, and command targets.
func ProfileItemCount(profile *config.Profile) int {
	if profile == nil {
		return 0
	}
	return len(profile.Files) + len(profile.Directories) + len(profile.Commands)
}

// Service collects profile evidence and records each session outcome.
type Service struct {
	ds         *workspace.Store
	dialer     remote.Dialer
	onProgress func(Progress)
}

// SetProgress registers an optional callback for per-item collection updates.
// Callbacks may fire concurrently during CollectHosts.
func (s *Service) SetProgress(fn func(Progress)) {
	s.onProgress = fn
}

type Result struct {
	SessionID        int64
	Host             string
	OutputDir        string
	Success          bool
	FilesCollected   int
	CommandsRun      int
	BytesTransferred int64
	Duration         time.Duration
	Error            error
	FailedCount      int
	SkippedCount     int
	// Status is the committed session state, or unknown if finalization fails.
	// Attempts without a session report failed or cancelled.
	Status string
}

func New(ds *workspace.Store, dialer remote.Dialer) *Service {
	return &Service{
		ds:     ds,
		dialer: dialer,
	}
}

// CollectHosts reports each completed host serially and joins all workers before returning.
func (s *Service) CollectHosts(ctx context.Context, targets []credential.Access, profile *config.Profile, workers int, outputBase string, completed func(*Result)) error {
	if workers < 1 || workers > 1024 {
		return fmt.Errorf("collection concurrency must be between 1 and 1024")
	}
	jobs := make(chan credential.Access)
	results := make(chan *Result)
	var group sync.WaitGroup
	for range min(workers, len(targets)) {
		group.Add(1)
		go func() {
			defer group.Done()
			for item := range jobs {
				if ctx.Err() != nil {
					return
				}
				results <- s.collectTarget(ctx, item, profile, outputBase)
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, item := range targets {
			select {
			case jobs <- item:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { group.Wait(); close(results) }()
	for result := range results {
		if completed != nil {
			completed(result)
		}
	}
	return ctx.Err()
}

func (s *Service) collectTarget(ctx context.Context, access credential.Access, profile *config.Profile, outputBase string) *Result {
	sshCfg, err := remote.SSHConfigForCredential(access)
	if err == nil {
		result, err := s.CollectHost(ctx, &access, profile, sshCfg, outputBase, 0)
		if err != nil {
			result.Error = err
		}
		return result
	}
	result := &Result{Host: access.Address, Status: "failed", Error: err}
	session, dbErr := s.prepareSession(ctx, &access, profile, outputBase, 0)
	if dbErr == nil {
		result.SessionID, result.OutputDir = session.ID, session.OutputDir
		var summary ItemSummary
		summary, dbErr = s.finishCollectionSession(session.ID, "failed", err.Error()) //nolint:contextcheck // Record failed setup even after cancellation.
		result.Status = summary.Status
		if dbErr != nil {
			result.Status = "unknown"
		}
	} else if ctx.Err() != nil {
		result.Status = "cancelled"
	}
	result.Error = errors.Join(err, dbErr)
	return result
}

func (s *Service) expandWildcardPaths(ctx context.Context, pattern string, cmdExecutor *remote.CommandExecutor, access *credential.Access, requiresSudo bool) ([]string, error) {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}, nil
	}

	// Expand the pattern without treating literal path characters as shell syntax.
	expandCmd := remote.Command{Text: fmt.Sprintf("ls -d -- %s 2>/dev/null", remote.ShellQuoteGlob(pattern))}
	if requiresSudo {
		var canUseSudo bool
		expandCmd, canUseSudo = remote.BuildSudoCommand(expandCmd.Text, access.CredType, access.Secret.Reveal(), access.SudoNoPass)
		if !canUseSudo {
			return []string{}, fmt.Errorf("wildcard expansion requires sudo but cannot use it (key-based auth without passwordless sudo)")
		}
	}
	cmdResult, err := cmdExecutor.Execute(ctx, expandCmd, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("wildcard expansion failed for %s: %w", pattern, err)
	}
	if cmdResult.TimedOut || errors.Is(cmdResult.Error, context.Canceled) || errors.Is(cmdResult.Error, context.DeadlineExceeded) {
		return nil, fmt.Errorf("wildcard expansion failed for %s: %w", pattern, cmdResult.Error)
	}
	if !cmdResult.Success || strings.TrimSpace(cmdResult.Stdout) == "" {
		if strings.TrimSpace(cmdResult.Stderr) != "" && cmdResult.Error != nil {
			return nil, fmt.Errorf("wildcard expansion failed for %s: %w", pattern, cmdResult.Error)
		}
		return nil, fmt.Errorf("%s matched no paths: %w", pattern, errNoMatches)
	}

	paths := strings.Split(strings.TrimSpace(cmdResult.Stdout), "\n")

	const maxMatches = 1000
	if len(paths) > maxMatches {
		log.Debug().Str("pattern", pattern).Int("matches", len(paths)).Int("limit", maxMatches).Msg("wildcard matches limited")
		paths = paths[:maxMatches]
	}

	return paths, nil
}

// CollectHost starts a session under outputBase or resumes its recorded directory.
// An empty outputBase uses the datastore's collection directory.
func (s *Service) CollectHost(ctx context.Context, access *credential.Access, profile *config.Profile, sshConfig *ssh.ClientConfig, outputBase string, sessionID int64) (result *Result, err error) {
	result = &Result{Host: access.Address, Status: "failed"}
	started := time.Now()
	defer func() { result.Duration = time.Since(started) }()
	if err := ctx.Err(); err != nil {
		result.Status = "cancelled"
		result.Error = err
		return result, err
	}
	session, err := s.prepareSession(ctx, access, profile, outputBase, sessionID)
	if err != nil {
		if ctx.Err() != nil {
			result.Status = "cancelled"
		}
		result.Error = err
		return result, err
	}
	result.SessionID, result.OutputDir = session.ID, session.OutputDir
	defer func() {
		status, message := "", ""
		if ctx.Err() != nil {
			if !errors.Is(err, ctx.Err()) {
				err = errors.Join(err, ctx.Err())
			}
			status = "cancelled"
		} else if err != nil {
			status = "failed"
		}
		if err != nil {
			message = err.Error()
		}
		summary, finalErr := s.finishCollectionSession(session.ID, status, message) //nolint:contextcheck // Record the outcome after cancellation.
		result.Status = summary.Status
		if finalErr != nil {
			result.Status = "unknown"
			err = errors.Join(err, fmt.Errorf("record collection outcome: %w", finalErr))
		}
		result.Success = err == nil && summary.Status == "completed" && status == ""
		result.FailedCount, result.SkippedCount = summary.Failed, summary.Skipped
		result.Error = err
	}()
	items, err := s.ds.DB.GetCollectionItems(session.ID)
	if err != nil {
		return result, fmt.Errorf("load collection items: %w", err)
	}
	completed := make(map[collectionItemKey]bool)
	for _, item := range items {
		if item.Status == "success" || item.Status == "skipped" {
			completed[collectionItemKey{itemType: item.Type, source: item.Source}] = true
		}
	}
	client, err := remote.DialWithDeadline(ctx, s.dialer, "tcp", access.Address, sshConfig)
	if err != nil {
		return result, fmt.Errorf("connect to host: %w", err)
	}
	defer func() { _ = client.Close() }()
	// Closing the connection interrupts blocking SSH and SFTP calls.
	stopClose := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stopClose()
	fileTransfer, err := transfer.New(client, session.OutputDir)
	if err != nil {
		return result, fmt.Errorf("start file transfer: %w", err)
	}
	defer func() { _ = fileTransfer.Close() }()
	run := &hostCollectionRun{
		service: s, ctx: ctx, access: access, profile: profile,
		fileTransfer: fileTransfer, cmdExecutor: remote.NewCommandExecutor(client),
		completedItems: completed, result: result, outputDir: session.OutputDir,
		addr: access.Address, user: access.User, sessionID: session.ID,
		itemsTotal: ProfileItemCount(profile),
	}
	for _, collect := range []func() error{run.collectFiles, run.collectDirectories, run.collectCommands} {
		if err := collect(); err != nil {
			return result, err
		}
	}
	run.reportProgress(run.itemsTotal, "")
	return result, nil
}

func (s *Service) prepareSession(ctx context.Context, access *credential.Access, profile *config.Profile, outputBase string, sessionID int64) (*store.CollectionSession, error) {
	var session *store.CollectionSession
	err := s.ds.DB.Atomic(ctx, func(tx *store.DB) error {
		if sessionID != 0 {
			var err error
			session, err = tx.GetCollectionSession(sessionID)
			if err != nil {
				return err
			}
			if session.Address != access.Address || session.ProxyScope != target.NormalizeScopeID(access.ProxyScope) || session.User != access.User || session.Profile != profile.Name {
				return fmt.Errorf("session %d does not match this host, account, and profile", sessionID)
			}
			if session.OutputDir == "" {
				return fmt.Errorf("session %d cannot resume without a saved evidence directory", sessionID)
			}
			return tx.UpdateCollectionSession(sessionID, "running", 0, 0, 0, 0)
		}
		if outputBase == "" {
			outputBase = filepath.Join(s.ds.RootDir, "collection")
		}
		var err error
		sessionID, err = tx.CreateCollectionSession(access.Address, access.ProxyScope, access.User, profile.Name)
		if err != nil {
			return err
		}
		outputDir, err := filepath.Abs(filepath.Join(workspace.CollectionHostPath(outputBase, access.Address, access.ProxyScope), fmt.Sprintf("session-%d", sessionID)))
		if err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE collection_sessions SET output_dir = ? WHERE id = ?", outputDir, sessionID); err != nil {
			return err
		}
		session, err = tx.GetCollectionSession(sessionID)
		return err
	})
	return session, err
}

func (s *Service) finishCollectionSession(sessionID int64, forcedStatus, errorMessage string) (ItemSummary, error) {
	var summary ItemSummary
	err := s.ds.DB.Atomic(context.Background(), func(tx *store.DB) error {
		activeStatus := "failed"
		activeError := "operation ended before item completed"
		if forcedStatus == "cancelled" {
			activeStatus = "cancelled"
			activeError = "operation cancelled"
		}
		if errorMessage != "" {
			activeError = errorMessage
		}
		if _, err := tx.Exec(`
			UPDATE collection_items
			SET status = ?, error = CASE WHEN COALESCE(error, '') = '' THEN ? ELSE error END
			WHERE session_id = ? AND status IN ('pending', 'running')`,
			activeStatus, activeError, sessionID,
		); err != nil {
			return err
		}
		items, err := tx.GetCollectionItems(sessionID)
		if err != nil {
			return err
		}
		summary = SummarizeItems(items)
		if forcedStatus != "" {
			summary.Status = forcedStatus
		}
		if err := tx.UpdateCollectionSession(
			sessionID, summary.Status, summary.Total, summary.Success, summary.Failed, summary.Bytes,
		); err != nil {
			return err
		}
		return tx.CompleteCollectionSession(sessionID, summary.Status, errorMessage)
	})
	if err != nil {
		return ItemSummary{}, err
	}
	return summary, nil
}
