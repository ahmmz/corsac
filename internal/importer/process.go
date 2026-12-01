package importer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/ahmmz/corsac/internal/credential"
	"github.com/ahmmz/corsac/internal/files"
	"github.com/ahmmz/corsac/internal/remote"
	"github.com/ahmmz/corsac/internal/store"
	"github.com/ahmmz/corsac/internal/target"
	"github.com/ahmmz/corsac/internal/transfer"
)

type Options struct {
	Input            io.Reader
	DefaultUser      string
	SourceHost       string
	Notes            string
	ProxyHost        string
	ProxyUser        string
	ProxyPass        string
	ProxyKey         string
	ProxyFingerprint string
	Concurrency      int
	Database         *store.DB
	TempDir          string
}

type Match struct {
	Credential  credential.Entry
	KeyDetails  *credential.KeyDetails
	Kind        Kind
	Path        string
	Error       error
	IsMalformed bool
	IsEncrypted bool
}

type Kind string

const (
	KindPassword Kind = "password"
	KindSSHKey   Kind = "ssh_key"
)

// parseRemoteSource splits a [user@]host:path import source while ignoring
// local paths such as Windows drive-letter paths (C:\...) or paths with a
// separator before the colon.
func parseRemoteSource(value string) (host, remoteUser, remotePath string, ok bool) {
	hostPart, remotePath, hasColon := strings.Cut(value, ":")
	if !hasColon || hostPart == "" || remotePath == "" {
		return "", "", "", false
	}
	if len(hostPart) == 1 && ((hostPart[0] >= 'a' && hostPart[0] <= 'z') || (hostPart[0] >= 'A' && hostPart[0] <= 'Z')) {
		return "", "", "", false
	}
	if strings.ContainsAny(hostPart, `/\`) {
		return "", "", "", false
	}
	host = hostPart
	if u, h, hasUser := strings.Cut(hostPart, "@"); hasUser {
		remoteUser = u
		host = h
	}
	if host == "" {
		return "", "", "", false
	}
	return host, remoteUser, remotePath, true
}

func processPaths(ctx context.Context, paths []string, opts Options, onMatch func(Match)) {
	for _, pathPattern := range paths {
		if ctx.Err() != nil {
			return
		}

		if pathPattern == "-" {
			input := opts.Input
			if input == nil {
				input = strings.NewReader("")
			}
			processPasswordReader(ctx, input, "stdin", opts, onMatch)
			continue
		}

		if host, remoteUser, remotePath, isRemote := parseRemoteSource(pathPattern); isRemote {
			processRemoteImport(ctx, host, remotePath, remoteUser, opts, onMatch)
			continue
		}

		expandedPattern, err := files.ExpandTildePath(pathPattern)
		if err != nil {
			onMatch(Match{Path: pathPattern, Error: fmt.Errorf("failed to expand path: %w", err)})
			continue
		}

		matchedPaths, err := filepath.Glob(expandedPattern)
		if err != nil {
			onMatch(Match{Path: pathPattern, Error: fmt.Errorf("invalid pattern: %w", err)})
			continue
		}

		if len(matchedPaths) == 0 {
			matchedPaths = []string{expandedPattern}
		}

		for _, path := range matchedPaths {
			if ctx.Err() != nil {
				return
			}

			fileInfo, err := os.Stat(path)
			if err != nil {
				// Match.Path already names the file.
				if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
					err = pathErr.Err
				}
				onMatch(Match{Path: path, Error: fmt.Errorf("failed to stat: %w", err)})
				continue
			}

			if fileInfo.IsDir() {
				walkErr := filepath.WalkDir(path, func(filePath string, d fs.DirEntry, walkErr error) error {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if walkErr != nil {
						return walkErr
					}
					if d.IsDir() {
						return nil
					}
					processImportFile(ctx, filePath, true, opts, onMatch)
					return nil
				})
				if walkErr != nil && ctx.Err() == nil {
					onMatch(Match{Path: path, Error: fmt.Errorf("walk directory: %w", walkErr)})
				}
			} else {
				processImportFile(ctx, path, false, opts, onMatch)
			}
		}
	}
}

func processImportFile(ctx context.Context, path string, isRecursive bool, opts Options, onMatch func(Match)) {
	fileData, err := os.ReadFile(path) //nolint:gosec // The import command reads the path selected by the operator or WalkDir.
	if err != nil {
		// Match.Path already names the file.
		if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
			err = pathErr.Err
		}
		onMatch(Match{Path: path, Error: fmt.Errorf("failed to read file: %w", err)})
		return
	}

	content := string(fileData)
	keys := splitMultipleKeys(content)

	if len(keys) > 0 {
		processKeys(keys, path, opts, onMatch)
		return
	}
	if strings.Contains(content, "-----BEGIN") {
		onMatch(Match{
			Kind:        KindSSHKey,
			Path:        path,
			Error:       fmt.Errorf("incomplete or invalid private SSH key block"),
			IsMalformed: true,
		})
		return
	}

	if isRecursive {
		// Skip non-key files when walking a directory.
		return
	}

	r := strings.NewReader(content)
	processPasswordReader(ctx, r, path, opts, onMatch)
}

func processKeys(keys []string, path string, opts Options, onMatch func(Match)) {
	for _, privateKey := range keys {
		credType, _ := credential.DetectType(privateKey)

		if credType == "encrypted_key" {
			onMatch(Match{Kind: KindSSHKey, Path: path, IsEncrypted: true, Error: fmt.Errorf("key is encrypted")})
			continue
		}

		if credType != "key" {
			onMatch(Match{Kind: KindSSHKey, Path: path, IsMalformed: true, Error: fmt.Errorf("invalid key format")})
			continue
		}

		details, err := credential.ParseKeyDetails(privateKey)
		if err != nil {
			onMatch(Match{Kind: KindSSHKey, Path: path, IsMalformed: true, Error: fmt.Errorf("failed to parse key details: %w", err)})
			continue
		}

		cred := credential.Entry{
			User:       opts.DefaultUser,
			Secret:     credential.Secret(privateKey),
			SourceHost: opts.SourceHost,
			Notes:      opts.Notes,
		}

		onMatch(Match{
			Credential: cred,
			KeyDetails: &details,
			Kind:       KindSSHKey,
			Path:       path,
		})
	}
}

func processPasswordReader(ctx context.Context, r io.Reader, path string, opts Options, onMatch func(Match)) {
	lines := readLinesWithContext(ctx, r)

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case line, ok := <-lines:
			if !ok {
				break loop
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if credential.IsSSHPublicKey(line) {
				onMatch(Match{
					Kind:        KindSSHKey,
					Path:        path,
					Error:       fmt.Errorf("public SSH key does not contain private key material"),
					IsMalformed: true,
				})
				continue
			}

			var user, password string
			if strings.Contains(line, ":") {
				parts := strings.SplitN(line, ":", 2)
				user = strings.TrimSpace(parts[0])
				password = strings.TrimSpace(parts[1])
			} else {
				password = strings.TrimSpace(line)
				user = opts.DefaultUser
			}

			if user == "" || password == "" {
				onMatch(Match{Kind: KindPassword, Path: path, IsMalformed: true, Error: fmt.Errorf("malformed password format")})
				continue
			}

			cred := credential.Entry{
				User:       user,
				Secret:     credential.Secret(password),
				SourceHost: opts.SourceHost,
				Notes:      opts.Notes,
			}

			onMatch(Match{
				Credential: cred,
				Kind:       KindPassword,
				Path:       path,
			})
		}
	}
}

// processRemoteImport fetches remote files/dirs via SFTP and parses them.
func processRemoteImport(ctx context.Context, host, remotePath, remoteUser string, opts Options, onMatch func(Match)) {
	if opts.Database == nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("database required for remote import")})
		return
	}

	targetScope := target.NormalizeScopeID(opts.ProxyHost)
	access, err := opts.Database.GetHighestPrivilegeCredential(host, targetScope)
	if err != nil || access == nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("no credentials found for host %s", host)})
		return
	}

	dialer, _, err := remote.GetConfiguredDialer(ctx, opts.ProxyHost, opts.ProxyUser, opts.ProxyPass, opts.ProxyKey, opts.ProxyFingerprint,
		opts.Database.GetHighestPrivilegeCredential, opts.Concurrency)

	if err != nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to initialize dialer: %w", err)})
		return
	}
	if closer, ok := dialer.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}

	client, err := remote.ConnectToHost(ctx, dialer, *access)
	if err != nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to connect to host: %w", err)})
		return
	}
	defer func() { _ = client.Close() }()

	tempSessionDir := filepath.Join(opts.TempDir, fmt.Sprintf("import_%d", time.Now().UnixNano()))
	if err := os.MkdirAll(tempSessionDir, 0700); err != nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to create temp dir: %w", err)})
		return
	}
	defer func() { _ = os.RemoveAll(tempSessionDir) }()

	ft, err := transfer.New(client, tempSessionDir)
	if err != nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to initialize file transfer: %w", err)})
		return
	}
	defer func() { _ = ft.Close() }()

	sftpClient := ft.GetSFTPClient()
	info, err := sftpClient.Stat(remotePath)
	if err != nil {
		onMatch(Match{Path: remotePath, Error: fmt.Errorf("remote path does not exist: %w", err)})
		return
	}

	var downloadedPaths []string

	if info.IsDir() {
		var results []*transfer.Result
		if access.SudoNoPass {
			results, err = ft.DownloadDirectoryWithSudo(ctx, remotePath, tempSessionDir, nil, 0, 0, access)
		} else {
			results, err = ft.DownloadDirectory(ctx, remotePath, tempSessionDir, nil, 0, 0)
		}
		if err != nil {
			onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to download remote directory: %w", err)})
			return
		}
		for _, res := range results {
			if res.Success && !res.Skipped {
				downloadedPaths = append(downloadedPaths, res.DestinationPath)
			}
		}
	} else {
		localDest := filepath.Join(tempSessionDir, filepath.Base(remotePath))
		var result *transfer.Result
		if access.SudoNoPass {
			result, err = ft.DownloadFileWithSudo(ctx, remotePath, localDest, 0, access)
		} else {
			result, err = ft.DownloadFile(ctx, remotePath, localDest, 0)
		}
		if err != nil {
			onMatch(Match{Path: remotePath, Error: fmt.Errorf("failed to download remote file: %w", err)})
			return
		}
		if result != nil && result.Success && !result.Skipped {
			downloadedPaths = append(downloadedPaths, result.DestinationPath)
		}
	}

	sourceHost := opts.SourceHost
	if sourceHost == "" {
		sourceHost = host
	}
	defaultUser := opts.DefaultUser
	if defaultUser == "" && remoteUser != "" {
		defaultUser = remoteUser
	}

	subOpts := opts
	subOpts.SourceHost = sourceHost
	subOpts.DefaultUser = defaultUser

	if info.IsDir() {
		walkErr := filepath.WalkDir(tempSessionDir, func(filePath string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if d.IsDir() {
				return nil
			}
			processImportFile(ctx, filePath, true, subOpts, onMatch)
			return nil
		})
		if walkErr != nil {
			onMatch(Match{Path: remotePath, Error: fmt.Errorf("walk downloaded directory: %w", walkErr)})
		}
	} else {
		for _, lp := range downloadedPaths {
			processImportFile(ctx, lp, false, subOpts, onMatch)
		}
	}
}

func splitMultipleKeys(content string) []string {
	var keys []string
	lines := strings.Split(content, "\n")
	var currentKey strings.Builder
	inKey := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		if strings.HasPrefix(trimmed, "-----BEGIN") {
			inKey = true
			currentKey.Reset()
			currentKey.WriteString(line)
			currentKey.WriteString("\n")
			continue
		}

		if strings.HasPrefix(trimmed, "-----END") {
			if inKey {
				currentKey.WriteString(line)
				currentKey.WriteString("\n")
				keyStr := currentKey.String()

				if strings.Contains(keyStr, "-----BEGIN") && strings.Contains(keyStr, "-----END") {
					keys = append(keys, keyStr)
				}

				inKey = false
				currentKey.Reset()
			}
			continue
		}

		if inKey {
			currentKey.WriteString(line)
			currentKey.WriteString("\n")
		}
	}
	return keys
}

func readLinesWithContext(ctx context.Context, r io.Reader) <-chan string {
	lines := make(chan string)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			text := scanner.Text()
			select {
			case <-ctx.Done():
				return
			case lines <- text:
			}
		}
		if err := scanner.Err(); err != nil {
			log.Error().Err(err).Msg("line reader failed")
		}
	}()
	return lines
}
