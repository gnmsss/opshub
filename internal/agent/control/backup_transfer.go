package control

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultTransferTimeoutSeconds = 600
	defaultMaxTransferBytes       = 32 * 1024 * 1024 * 1024 // 32 GiB
)

// DirectUploadOptions configures a pure-Go HTTP/TLS streaming upload from the
// managed host to an S3/MinIO presigned URL (never invoking curl/exec).
type DirectUploadOptions struct {
	URL               string
	Method            string
	Headers           map[string]string
	LocalPath         string
	MaxBytes          int64
	TimeoutSeconds    int
	CACertPEM         []byte
	MultipartPartURLs []string
	MultipartPartSize int64
}

// DirectUploadResult reports verified streaming transfer metadata.
type DirectUploadResult struct {
	BytesSent int64
	SHA256    string
	ETag      string
	PartETags []string
}

// DirectDownloadOptions configures a pure-Go HTTP/TLS streaming download from an
// S3/MinIO presigned GET URL into a host file with streaming SHA-256 verification.
type DirectDownloadOptions struct {
	URL            string
	Method         string
	Headers        map[string]string
	DestPath       string
	ExpectedSHA256 string
	MaxBytes       int64
	TimeoutSeconds int
	CACertPEM      []byte
}

// DirectDownloadResult reports verified downloaded byte count and SHA-256 digest.
type DirectDownloadResult struct {
	BytesWritten int64
	SHA256       string
}

func buildTransferHTTPClient(timeoutSeconds int, caCertPEM []byte) (*http.Client, error) {
	if timeoutSeconds <= 0 {
		timeoutSeconds = defaultTransferTimeoutSeconds
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if len(caCertPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caCertPEM) {
			return nil, errors.New("backup transfer: invalid custom CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		ResponseHeaderTimeout: time.Duration(timeoutSeconds) * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSeconds) * time.Second,
	}, nil
}

func validateTransferURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("backup transfer: invalid presigned URL")
	}
	return nil
}

// UploadBackupArtifactDirect streams a local regular file directly to a presigned
// HTTP(S) upload URL (or multipart part URLs) while computing its SHA-256 digest.
func UploadBackupArtifactDirect(ctx context.Context, opts DirectUploadOptions) (*DirectUploadResult, error) {
	if opts.LocalPath == "" || !filepath.IsAbs(opts.LocalPath) {
		return nil, errors.New("backup transfer: local_path must be an absolute path")
	}
	info, err := os.Lstat(opts.LocalPath)
	if err != nil {
		return nil, fmt.Errorf("backup transfer: stat local file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("backup transfer: local_path must be a regular non-symlink file")
	}
	size := info.Size()
	if size <= 0 {
		return nil, errors.New("backup transfer: local file is empty")
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTransferBytes
	}
	if size > maxBytes {
		return nil, fmt.Errorf("backup transfer: file size %d exceeds max_bytes %d", size, maxBytes)
	}

	client, err := buildTransferHTTPClient(opts.TimeoutSeconds, opts.CACertPEM)
	if err != nil {
		return nil, err
	}

	f, err := os.Open(opts.LocalPath)
	if err != nil {
		return nil, fmt.Errorf("backup transfer: open local file: %w", err)
	}
	defer f.Close()

	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodPut
	}

	// Multipart upload path
	if len(opts.MultipartPartURLs) > 1 {
		partSize := opts.MultipartPartSize
		if partSize <= 0 {
			partSize = (size + int64(len(opts.MultipartPartURLs)) - 1) / int64(len(opts.MultipartPartURLs))
		}
		hasher := sha256.New()
		var totalSent int64
		etags := make([]string, 0, len(opts.MultipartPartURLs))

		for idx, partURL := range opts.MultipartPartURLs {
			remaining := size - totalSent
			if remaining <= 0 {
				break
			}
			chunkLen := partSize
			if chunkLen > remaining {
				chunkLen = remaining
			}
			if err := validateTransferURL(partURL); err != nil {
				return nil, fmt.Errorf("part %d: %w", idx+1, err)
			}
			sec := io.NewSectionReader(f, totalSent, chunkLen)
			body := io.TeeReader(sec, hasher)
			req, err := http.NewRequestWithContext(ctx, method, partURL, body)
			if err != nil {
				return nil, err
			}
			req.ContentLength = chunkLen
			for k, v := range opts.Headers {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			if err != nil {
				return nil, fmt.Errorf("backup transfer: multipart upload part %d failed: %w", idx+1, err)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return nil, fmt.Errorf("backup transfer: multipart upload part %d returned HTTP %d", idx+1, resp.StatusCode)
			}
			etags = append(etags, strings.Trim(resp.Header.Get("ETag"), `"`))
			totalSent += chunkLen
		}
		if totalSent != size {
			return nil, fmt.Errorf("backup transfer: multipart uploaded %d bytes, expected %d", totalSent, size)
		}
		return &DirectUploadResult{
			BytesSent: totalSent,
			SHA256:    hex.EncodeToString(hasher.Sum(nil)),
			PartETags: etags,
		}, nil
	}

	// Single PUT upload path
	if err := validateTransferURL(opts.URL); err != nil {
		return nil, err
	}
	hasher := sha256.New()
	body := io.TeeReader(io.LimitReader(f, size), hasher)
	req, err := http.NewRequestWithContext(ctx, method, opts.URL, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = size
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("backup transfer: upload failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("backup transfer: upload returned HTTP %d", resp.StatusCode)
	}
	return &DirectUploadResult{
		BytesSent: size,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		ETag:      strings.Trim(resp.Header.Get("ETag"), `"`),
	}, nil
}

// DownloadBackupArtifactDirect streams an HTTP(S) presigned download into a sibling
// temp file, verifies max_bytes and optional ExpectedSHA256 (fail-closed), and
// atomically renames the file to DestPath.
func DownloadBackupArtifactDirect(ctx context.Context, opts DirectDownloadOptions) (*DirectDownloadResult, error) {
	if err := validateTransferURL(opts.URL); err != nil {
		return nil, err
	}
	if opts.DestPath == "" || !filepath.IsAbs(opts.DestPath) {
		return nil, errors.New("backup transfer: dest_path must be an absolute path")
	}
	if st, err := os.Lstat(opts.DestPath); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("backup transfer: dest_path must not be a symlink")
	}

	expected := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if expected != "" {
		if len(expected) != 64 {
			return nil, errors.New("backup transfer: expected_sha256 must be 64 hex characters")
		}
		if _, err := hex.DecodeString(expected); err != nil {
			return nil, errors.New("backup transfer: expected_sha256 is not valid hex")
		}
	}

	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxTransferBytes
	}

	client, err := buildTransferHTTPClient(opts.TimeoutSeconds, opts.CACertPEM)
	if err != nil {
		return nil, err
	}

	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, opts.URL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("backup transfer: download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("backup transfer: download returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes {
		return nil, fmt.Errorf("backup transfer: content length %d exceeds max_bytes %d", resp.ContentLength, maxBytes)
	}

	dir := filepath.Dir(opts.DestPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("backup transfer: mkdir %s: %w", dir, err)
	}
	tmpFile, err := os.CreateTemp(dir, ".opshub-dl-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("backup transfer: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	success := false
	defer func() {
		if !success {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		return nil, err
	}

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmpFile, hasher), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("backup transfer: stream download: %w", err)
	}
	if n > maxBytes {
		return nil, fmt.Errorf("backup transfer: download exceeded max_bytes %d", maxBytes)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if expected != "" && subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return nil, fmt.Errorf("backup transfer: SHA-256 mismatch (expected %s, got %s)", expected, actual)
	}

	if err := tmpFile.Sync(); err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, opts.DestPath); err != nil {
		return nil, err
	}
	success = true
	return &DirectDownloadResult{
		BytesWritten: n,
		SHA256:       actual,
	}, nil
}
