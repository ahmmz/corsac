package shell

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"

	"github.com/ahmmz/corsac/internal/files"
)

const (
	TransferTokenBytes        = 32
	MaxHTTPUploadBytes  int64 = 5 << 30
	MaxHTTPExtractBytes int64 = files.DefaultMaxExtractBytes
)

// TransferHTTPServer serves file transfers locally, reached from a remote shell
// over an SSH tunnel.
type TransferHTTPServer struct {
	server          *http.Server
	uploadDir       string // Directory to serve files from (for downloads from remote)
	downloadDir     string // Directory to save uploaded files to (from remote)
	listener        net.Listener
	port            int
	transferToken   string
	maxUploadBytes  int64
	maxExtractBytes int64
	mu              sync.Mutex
	transfers       map[string]*TransferStatus
}

type TransferStatus struct {
	Filename  string
	Size      int64
	StartTime time.Time
	Hash      string
}

func NewTransferHTTPServer(uploadDir, downloadDir string) (*TransferHTTPServer, error) {
	transferToken, err := newTransferToken()
	if err != nil {
		return nil, fmt.Errorf("generate session transfer token: %w", err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("failed to find available port: %w", err)
	}

	tcpAddress, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		_ = listener.Close()
		return nil, fmt.Errorf("listener returned unexpected address type %T", listener.Addr())
	}
	port := tcpAddress.Port

	ts := &TransferHTTPServer{
		uploadDir:       uploadDir,
		downloadDir:     downloadDir,
		listener:        listener,
		port:            port,
		transferToken:   transferToken,
		maxUploadBytes:  MaxHTTPUploadBytes,
		maxExtractBytes: MaxHTTPExtractBytes,
		transfers:       make(map[string]*TransferStatus),
	}

	ts.server = &http.Server{
		Handler:      ts.handler(),
		ReadTimeout:  30 * time.Minute, // Long timeout for large files
		WriteTimeout: 30 * time.Minute,
	}

	return ts, nil
}

func (ts *TransferHTTPServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", ts.handleRoot)
	mux.HandleFunc("/list", ts.handleList)
	mux.HandleFunc("/status", ts.handleStatus)
	mux.HandleFunc("/rc", ts.handleRC)
	return ts.requireTransferToken(mux)
}

func newTransferToken() (string, error) {
	random := make([]byte, TransferTokenBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(random), nil
}

func (ts *TransferHTTPServer) requireTransferToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const bearerPrefix = "Bearer "
		authorization := r.Header.Get("Authorization")
		if !strings.HasPrefix(authorization, bearerPrefix) || !ts.validTransferToken(authorization[len(bearerPrefix):]) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (ts *TransferHTTPServer) validTransferToken(candidate string) bool {
	if ts.transferToken == "" || candidate == "" {
		return false
	}
	expectedHash := sha256.Sum256([]byte(ts.transferToken))
	candidateHash := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(expectedHash[:], candidateHash[:]) == 1
}

func (ts *TransferHTTPServer) Start() error {
	go func() {
		if err := ts.server.Serve(ts.listener); err != nil && err != http.ErrServerClosed {
			log.Error().Err(err).Msg("HTTP transfer server failed")
		}
	}()

	log.Debug().Int("port", ts.port).Msg("HTTP transfer server started")
	return nil
}

func (ts *TransferHTTPServer) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return ts.server.Shutdown(ctx)
}

func (ts *TransferHTTPServer) GetPort() int {
	return ts.port
}

func (ts *TransferHTTPServer) handleRoot(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		ts.handleDownload(w, r)
	case http.MethodPut:
		ts.handleUpload(w, r)
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleDownload serves files from the upload directory (remote shell fetches
// with wget http://localhost:PORT/filename). A directory is sent as a tar.gz.
func (ts *TransferHTTPServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	filename := strings.TrimPrefix(r.URL.Path, "/")
	if filename == "" {
		ts.handleList(w, r)
		return
	}

	filename = filepath.Clean(filename)
	if strings.Contains(filename, "..") {
		http.Error(w, "Invalid filename", http.StatusBadRequest)
		return
	}

	filePath := filepath.Join(ts.uploadDir, filename)

	info, err := os.Stat(filePath) //nolint:gosec // G703: filename is Cleaned and ".." rejected above, then joined to a fixed dir.
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		log.Debug().Str("file", filename).Msg("HTTP download file not found")
		return
	}

	if info.IsDir() {
		ts.handleDirectoryDownload(w, r, filePath, filename)
		return
	}

	ts.streamDownload(w, filePath, filename, info.Size())
}

func (ts *TransferHTTPServer) streamDownload(w http.ResponseWriter, filePath, filename string, size int64) {
	ts.mu.Lock()
	ts.transfers[filename] = &TransferStatus{
		Filename:  filename,
		Size:      size,
		StartTime: time.Now(),
	}
	ts.mu.Unlock()

	file, err := os.Open(filePath) //nolint:gosec // The request path passed the configured-root containment check.
	if err != nil {
		http.Error(w, "Failed to open file", http.StatusInternalServerError)
		return
	}
	defer func() { _ = file.Close() }()

	hash := sha256.New()
	tee := io.TeeReader(file, hash)

	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filepath.Base(filename)))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", size))

	written, err := io.Copy(w, tee)
	if err != nil {
		log.Error().Err(err).Str("file", filename).Msg("HTTP file download failed")
		return
	}

	hashStr := hex.EncodeToString(hash.Sum(nil))

	ts.mu.Lock()
	if status, ok := ts.transfers[filename]; ok {
		status.Hash = hashStr
	}
	ts.mu.Unlock()

	log.Debug().Str("file", filename).Int64("bytes", written).Str("sha256", hashStr).Msg("HTTP file download completed")
}

// handleDirectoryDownload streams a directory to the response as a tar.gz.
func (ts *TransferHTTPServer) handleDirectoryDownload(w http.ResponseWriter, _ *http.Request, dirPath, dirName string) {
	ts.mu.Lock()
	ts.transfers[dirName] = &TransferStatus{
		Filename:  dirName,
		StartTime: time.Now(),
	}
	ts.mu.Unlock()

	archiveName := filepath.Base(dirName) + ".tar.gz"
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", archiveName))
	w.Header().Set("Content-Type", "application/gzip")

	// Stream the archive directly, avoiding a temporary file.
	hash := sha256.New()
	multiWriter := io.MultiWriter(w, hash)

	if err := files.WriteTarGz(multiWriter, dirPath, gzip.DefaultCompression); err != nil {
		log.Error().Err(err).Str("directory", dirName).Msg("HTTP directory archive failed")
		return
	}

	hashStr := hex.EncodeToString(hash.Sum(nil))

	ts.mu.Lock()
	if status, ok := ts.transfers[dirName]; ok {
		status.Hash = hashStr
	}
	ts.mu.Unlock()

	log.Debug().Str("directory", dirName).Str("sha256", hashStr).Msg("HTTP directory download completed")
}

// handleUpload receives a PUT upload from the remote shell, e.g.
// curl -T "/path/to/file" http://localhost:PORT/filename.
func (ts *TransferHTTPServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, ts.maxUploadBytes)
	filename := strings.TrimPrefix(r.URL.Path, "/")
	if filename == "" {
		http.Error(w, "Filename required", http.StatusBadRequest)
		return
	}

	filename = filepath.Clean(filename)
	if strings.Contains(filename, "..") {
		http.Error(w, "Invalid filename", http.StatusBadRequest)
		return
	}

	if err := os.MkdirAll(ts.downloadDir, 0700); err != nil {
		http.Error(w, "Failed to create directory", http.StatusInternalServerError)
		return
	}

	isTarGz := strings.HasSuffix(filename, ".tar.gz") || strings.HasSuffix(filename, ".tgz")

	if isTarGz {
		// Extract the archive straight into the download directory.
		if err := files.ExtractTarGzFromReader(r.Body, ts.downloadDir, ts.maxExtractBytes, 0); err != nil {
			if isUploadLimitError(err) {
				http.Error(w, "Upload exceeds size limit", http.StatusRequestEntityTooLarge)
			} else {
				http.Error(w, "Failed to extract archive", http.StatusInternalServerError)
			}
			log.Error().Err(err).Msg("HTTP archive extraction failed")
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if _, err := fmt.Fprintf(w, "Uploaded and extracted: %s\nSaved to: %s\n", html.EscapeString(filename), ts.downloadDir); err != nil {
			log.Debug().Err(err).Msg("HTTP upload response failed")
		}
		log.Debug().Str("file", filename).Str("destination", ts.downloadDir).Msg("HTTP archive upload completed")
		return
	}

	destPath, err := files.JoinWithinRoot(ts.downloadDir, filename)
	if err != nil {
		http.Error(w, "Invalid filename", http.StatusBadRequest)
		return
	}
	destFile, err := files.CreateAtomicFileWithinRoot(ts.downloadDir, destPath, 0600)
	if err != nil {
		http.Error(w, "Failed to create file", http.StatusInternalServerError)
		return
	}
	defer destFile.Abort()

	ts.mu.Lock()
	ts.transfers[filename] = &TransferStatus{
		Filename:  filename,
		StartTime: time.Now(),
	}
	ts.mu.Unlock()

	hash := sha256.New()
	multiWriter := io.MultiWriter(destFile, hash)

	written, err := io.Copy(multiWriter, r.Body)
	if err != nil {
		if isUploadLimitError(err) {
			http.Error(w, "Upload exceeds size limit", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Failed to save file", http.StatusInternalServerError)
		}
		return
	}
	if err := destFile.Commit(); err != nil {
		http.Error(w, "Failed to save file", http.StatusInternalServerError)
		return
	}

	hashStr := hex.EncodeToString(hash.Sum(nil))

	ts.mu.Lock()
	if status, ok := ts.transfers[filename]; ok {
		status.Size = written
		status.Hash = hashStr
	}
	ts.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The response is plain text with nosniff, including the operator-selected path.
	//nolint:gosec // G705: this response is not interpreted as HTML.
	if _, err := fmt.Fprintf(w, "Uploaded: %s (%d bytes)\nSHA256: %s\nSaved to: %s\n",
		html.EscapeString(filename), written, hashStr, destPath); err != nil {
		log.Debug().Err(err).Msg("HTTP upload response failed")
	}

	log.Debug().Str("file", filename).Int64("bytes", written).Str("sha256", hashStr).Str("destination", destPath).Msg("HTTP file upload completed")
}

func isUploadLimitError(err error) bool {
	var maxBytesErr *http.MaxBytesError
	return errors.As(err, &maxBytesErr) || errors.Is(err, files.ErrExtractionLimit)
}

func (ts *TransferHTTPServer) handleList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	entries, err := os.ReadDir(ts.uploadDir)
	if err != nil {
		http.Error(w, "Failed to read directory", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprint(w, "Available files and directories for download:\n\n")

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		_, _ = fmt.Fprintf(w, "%-40s %10s (directory)\n", entry.Name()+"/", "DIR")
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		_, _ = fmt.Fprintf(w, "%-40s %10d bytes\n", entry.Name(), info.Size())
	}

	_, _ = fmt.Fprint(w, "\nUsage:\n")
	_, _ = fmt.Fprint(w, "  Files:       xdl <filename>\n")
	_, _ = fmt.Fprint(w, "  Directories: xdl <dirname>  (auto-compressed as .tar.gz)\n")
	_, _ = fmt.Fprintf(w, "  Direct:      wget http://localhost:%d/<name>\n", ts.port)
}

func (ts *TransferHTTPServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	w.Header().Set("Content-Type", "text/plain")
	_, _ = fmt.Fprint(w, "Transfer Status:\n\n")

	if len(ts.transfers) == 0 {
		_, _ = fmt.Fprint(w, "No transfers yet\n")
		return
	}

	for _, status := range ts.transfers {
		duration := time.Since(status.StartTime)
		_, _ = fmt.Fprintf(w, "%-40s %10d bytes %10s SHA256: %s\n",
			status.Filename, status.Size, duration.Round(time.Millisecond), status.Hash)
	}
}

// handleRC serves DefaultInitScript so remote shells can fetch the init script.
func (ts *TransferHTTPServer) handleRC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
	w.Header().Set("Content-Disposition", "inline; filename=\"corsacrc\"")

	// Fill session-specific placeholders before serving.
	initScript := strings.ReplaceAll(DefaultInitScript, "{{PORT}}", fmt.Sprintf("%d", ts.port))

	_, err := w.Write([]byte(initScript))
	if err != nil {
		log.Warn().Err(err).Msg("init-script response failed")
		return
	}

	log.Debug().Msg("init script served")
}

// SetupRemotePortForward forwards remote 127.0.0.1:localPort to the local HTTP
// server, making it reachable from the remote host.
func SetupRemotePortForward(client *ssh.Client, localPort int) error {
	listener, err := client.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return fmt.Errorf("%w", err)
	}

	go func() {
		for {
			remoteConn, err := listener.Accept()
			if err != nil {
				log.Debug().Err(err).Msg("remote port-forward listener closed")
				return
			}

			go func(remote net.Conn) {
				defer func() { _ = remote.Close() }()

				local, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
				if err != nil {
					log.Error().Err(err).Msg("local HTTP transfer connection failed")
					return
				}
				defer func() { _ = local.Close() }()

				done := make(chan struct{}, 2)

				go func() {
					_, _ = io.Copy(remote, local)
					done <- struct{}{}
				}()

				go func() {
					_, _ = io.Copy(local, remote)
					done <- struct{}{}
				}()

				<-done
			}(remoteConn)
		}
	}()

	log.Debug().Int("remote_port", localPort).Int("local_port", localPort).Msg("remote port forward established")
	return nil
}
