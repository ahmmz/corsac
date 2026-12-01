package shell

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmmz/corsac/internal/files"
)

func newTestTransferHTTPServer(t *testing.T) *TransferHTTPServer {
	t.Helper()
	uploadDir := t.TempDir()
	downloadDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uploadDir, "source.txt"), []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	token, err := newTransferToken()
	if err != nil {
		t.Fatal(err)
	}
	server := &TransferHTTPServer{
		uploadDir:       uploadDir,
		downloadDir:     downloadDir,
		port:            12345,
		transferToken:   token,
		maxUploadBytes:  MaxHTTPUploadBytes,
		maxExtractBytes: MaxHTTPExtractBytes,
		transfers:       make(map[string]*TransferStatus),
	}
	server.server = &http.Server{
		Handler:           server.handler(),
		ReadHeaderTimeout: time.Second,
	}
	return server
}

func TestTransferTokensAreStrongAndUnique(t *testing.T) {
	first, err := newTransferToken()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newTransferToken()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("separate transfer sessions received the same token")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		t.Fatalf("transfer token is not unpadded base64url: %v", err)
	}
	if len(decoded) != TransferTokenBytes {
		t.Fatalf("transfer token contains %d random bytes; want %d", len(decoded), TransferTokenBytes)
	}
}

func TestTransferHTTPServerRequiresTokenOnEveryRoute(t *testing.T) {
	server := newTestTransferHTTPServer(t)
	tests := []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/"},
		{method: http.MethodGet, path: "/source.txt"},
		{method: http.MethodPut, path: "/incoming.txt"},
		{method: http.MethodGet, path: "/list"},
		{method: http.MethodGet, path: "/status"},
		{method: http.MethodGet, path: "/rc"},
	}

	for _, test := range tests {
		authorizationTests := []struct {
			name  string
			value string
		}{
			{name: "missing token"},
			{name: "empty token", value: "Bearer "},
			{name: "wrong token", value: "Bearer wrong-token"},
		}
		for _, authorization := range authorizationTests {
			t.Run(test.method+" "+test.path+"/"+authorization.name, func(t *testing.T) {
				request := httptest.NewRequest(test.method, test.path, bytes.NewReader([]byte("content")))
				if authorization.value != "" {
					request.Header.Set("Authorization", authorization.value)
				}
				recorder := httptest.NewRecorder()
				server.server.Handler.ServeHTTP(recorder, request)
				if recorder.Code != http.StatusUnauthorized {
					t.Fatalf("status = %d; want %d", recorder.Code, http.StatusUnauthorized)
				}
				if recorder.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Fatal("unauthorized response does not request bearer authentication")
				}
			})
		}
	}
}

func TestTransferHTTPServerAcceptsTokenOnEveryRoute(t *testing.T) {
	server := newTestTransferHTTPServer(t)
	tests := []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/"},
		{method: http.MethodGet, path: "/source.txt"},
		{method: http.MethodPut, path: "/incoming.txt"},
		{method: http.MethodGet, path: "/list"},
		{method: http.MethodGet, path: "/status"},
		{method: http.MethodGet, path: "/rc"},
	}

	for _, test := range tests {
		t.Run(test.method+" "+test.path, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, bytes.NewReader([]byte("content")))
			request.Header.Set("Authorization", "Bearer "+server.transferToken)
			recorder := httptest.NewRecorder()
			server.server.Handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %q; want %d", recorder.Code, recorder.Body.String(), http.StatusOK)
			}
		})
	}
}

func TestTransferInitScriptDoesNotEmbedToken(t *testing.T) {
	server := newTestTransferHTTPServer(t)
	request := httptest.NewRequest(http.MethodGet, "/rc", nil)
	request.Header.Set("Authorization", "Bearer "+server.transferToken)
	recorder := httptest.NewRecorder()
	server.server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d; want %d", recorder.Code, http.StatusOK)
	}
	if strings.Contains(recorder.Body.String(), server.transferToken) {
		t.Fatal("init script response contains the session transfer token")
	}
	if !strings.Contains(recorder.Body.String(), "CORSAC_TRANSFER_TOKEN") {
		t.Fatal("init script does not read the session transfer token from its environment")
	}
}

type archiveEntry struct {
	name string
	data string
}

func makeTarGz(t *testing.T, entries ...archiveEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	gzipWriter := gzip.NewWriter(&output)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.data)), Typeflag: tar.TypeReg}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestExtractTarGzEnforcesAggregateLimit(t *testing.T) {
	archive := makeTarGz(t,
		archiveEntry{name: "one", data: "123456"},
		archiveEntry{name: "two", data: "abcdef"},
	)
	if err := files.ExtractTarGzFromReader(bytes.NewReader(archive), t.TempDir(), 10, 0); err == nil {
		t.Fatal("archive exceeding aggregate limit was accepted")
	}
}

func TestExtractTarGzLimitsFiles(t *testing.T) {
	archive := makeTarGz(t,
		archiveEntry{name: "first.txt", data: "first"},
		archiveEntry{name: "second.txt", data: "second"},
	)
	root := t.TempDir()
	if err := files.ExtractTarGzFromReader(bytes.NewReader(archive), root, 100, 1); err != nil {
		t.Fatalf("extract archive: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "first.txt")); err != nil {
		t.Fatalf("first file was not extracted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "second.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("second file exists or returned unexpected error: %v", err)
	}
}

func TestExtractTarGzRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	archive := makeTarGz(t, archiveEntry{name: "../outside", data: "bad"})
	if err := files.ExtractTarGzFromReader(bytes.NewReader(archive), root, 100, 0); err == nil {
		t.Fatal("traversing archive path was accepted")
	}
}

func TestExtractTarGzRejectsParentSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	archive := makeTarGz(t, archiveEntry{name: "linked/file", data: "bad"})
	if err := files.ExtractTarGzFromReader(bytes.NewReader(archive), root, 100, 0); err == nil {
		t.Fatal("archive extraction through parent symlink was accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "file")); !os.IsNotExist(err) {
		t.Fatalf("archive escaped extraction root: %v", err)
	}
}

func TestTransferHTTPServerRejectsOversizedUploads(t *testing.T) {
	tests := []struct {
		name         string
		filename     string
		body         func(*testing.T) []byte
		requestLimit int64
		extractLimit int64
		absentPath   string
	}{
		{
			name:         "regular request body",
			filename:     "oversized.txt",
			body:         func(*testing.T) []byte { return bytes.Repeat([]byte("x"), 33) },
			requestLimit: 32,
			extractLimit: 1024,
			absentPath:   "oversized.txt",
		},
		{
			name:     "expanded archive",
			filename: "oversized.tar.gz",
			body: func(t *testing.T) []byte {
				return makeTarGz(t, archiveEntry{name: "expanded.txt", data: "123456789"})
			},
			requestLimit: 1024,
			extractLimit: 8,
			absentPath:   "expanded.txt",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			downloadDir := t.TempDir()
			server := &TransferHTTPServer{
				downloadDir:     downloadDir,
				maxUploadBytes:  test.requestLimit,
				maxExtractBytes: test.extractLimit,
				transfers:       make(map[string]*TransferStatus),
			}
			request := httptest.NewRequest(http.MethodPut, "/"+test.filename, bytes.NewReader(test.body(t)))
			recorder := httptest.NewRecorder()
			server.handleRoot(recorder, request)
			response := recorder.Result()
			defer response.Body.Close()
			responseBody, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, body = %q; want %d", response.StatusCode, responseBody, http.StatusRequestEntityTooLarge)
			}
			if _, err := os.Stat(filepath.Join(downloadDir, test.absentPath)); !os.IsNotExist(err) {
				t.Fatalf("rejected upload left output behind: %v", err)
			}
		})
	}
}
