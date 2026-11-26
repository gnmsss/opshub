package infra

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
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

	"opshub/internal/modules/sysupgrade/domain"
	"opshub/internal/platform/extension"
)

const (
	// DefaultCEReleaseManifestURL is the official OpsHub CE signed release manifest URL.
	DefaultCEReleaseManifestURL = "https://github.com/gnmsss/opshub/releases/latest/download/manifest.json"
	MaxManifestBytes            = 2 << 20   // 2 MiB
	MaxSignatureBytes           = 4096      // 4 KiB
	MaxArchiveBytes             = 512 << 20 // 512 MiB
)

// ReleaseClient fetches signed release manifests and binary archives over HTTP(S).
type ReleaseClient struct {
	HTTPClient *http.Client
}

// NewReleaseClient constructs a ReleaseClient with optional custom TLS CA.
func NewReleaseClient(caCertPath string) (*ReleaseClient, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read update TLS CA cert: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid PEM in update TLS CA cert %s", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	return &ReleaseClient{
		HTTPClient: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Minute,
		},
	}, nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid release URL %q", raw)
	}
	return nil
}

// FetchManifestAndSig fetches raw manifest.json bytes and manifest.json.sig bytes.
func (c *ReleaseClient) FetchManifestAndSig(ctx context.Context, src extension.UpgradeSourceConfig) (rawManifest, rawSig []byte, err error) {
	manifestURL := strings.TrimSpace(src.ManifestURL)
	if manifestURL == "" {
		manifestURL = DefaultCEReleaseManifestURL
	}
	if err := validateHTTPURL(manifestURL); err != nil {
		return nil, nil, err
	}
	sigURL := manifestURL + ".sig"

	rawManifest, err = c.fetchBytes(ctx, manifestURL, src.Headers, MaxManifestBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch manifest.json: %w", err)
	}
	rawSig, err = c.fetchBytes(ctx, sigURL, src.Headers, MaxSignatureBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch manifest.json.sig: %w", err)
	}
	return rawManifest, rawSig, nil
}

func (c *ReleaseClient) fetchBytes(ctx context.Context, targetURL string, headers map[string]string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response from %s exceeds %d byte limit", targetURL, limit)
	}
	return data, nil
}

// DownloadArtifactToFile streams downloadURL to destPath while computing SHA-256.
func (c *ReleaseClient) DownloadArtifactToFile(ctx context.Context, downloadURL string, headers map[string]string, destPath string) (sha256Hex string, size int64, err error) {
	if err := validateHTTPURL(downloadURL); err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", 0, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("download release archive: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download release archive: HTTP %d", resp.StatusCode)
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return "", 0, err
	}
	tmp := destPath + ".downloading"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, MaxArchiveBytes+1))
	if err != nil {
		return "", 0, fmt.Errorf("stream release archive: %w", err)
	}
	if n == 0 {
		return "", 0, errors.New("downloaded archive is empty")
	}
	if n > MaxArchiveBytes {
		return "", 0, fmt.Errorf("downloaded archive exceeds %d byte limit", MaxArchiveBytes)
	}
	if err := f.Sync(); err != nil {
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp, destPath); err != nil {
		return "", 0, err
	}
	ok = true
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// ExtractedRelease describes files safely extracted from a release .tar.gz archive.
type ExtractedRelease struct {
	ServerBinaryPath string
	AgentsDir        string
	ManifestBytes    []byte
	SigBytes         []byte
}

const (
	// MaxExtractTotalBytes bounds cumulative uncompressed bytes extracted from a tar.gz (tar-bomb guard).
	MaxExtractTotalBytes int64 = 1 << 30 // 1 GiB
	// MaxTarEntries bounds total tar header entries scanned from an archive.
	MaxTarEntries = 2048
)

// ExtractReleaseTarGz safely extracts opshub-server, optional agents/*, and
// optional embedded manifest.json / manifest.json.sig from archivePath into destDir.
func ExtractReleaseTarGz(archivePath, destDir string) (*ExtractedRelease, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return nil, err
	}

	out := &ExtractedRelease{}
	tr := tar.NewReader(gz)
	var totalBytes int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > MaxTarEntries {
			return nil, fmt.Errorf("release archive exceeds maximum allowed entry count (%d)", MaxTarEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		base := filepath.Base(clean)
		parentBase := filepath.Base(filepath.Dir(clean))

		remaining := MaxExtractTotalBytes - totalBytes
		if remaining <= 0 {
			return nil, fmt.Errorf("release archive exceeds maximum total extracted size (%d bytes)", MaxExtractTotalBytes)
		}
		perFileMax := min(MaxArchiveBytes, remaining)

		switch {
		case base == "opshub-server":
			dst := filepath.Join(destDir, "opshub-server")
			n, err := extractLimitedFile(tr, dst, 0o755, perFileMax)
			if err != nil {
				return nil, err
			}
			totalBytes += n
			out.ServerBinaryPath = dst
		case parentBase == "agents" && strings.HasPrefix(base, "opshub-agent-"):
			agentsDir := filepath.Join(destDir, "agents")
			if err := os.MkdirAll(agentsDir, 0o700); err != nil {
				return nil, err
			}
			mode := os.FileMode(0o755)
			if strings.HasSuffix(base, ".sha256") {
				mode = 0o644
			}
			n, err := extractLimitedFile(tr, filepath.Join(agentsDir, base), mode, perFileMax)
			if err != nil {
				return nil, err
			}
			totalBytes += n
			out.AgentsDir = agentsDir
		case base == "manifest.json":
			b, err := io.ReadAll(io.LimitReader(tr, MaxManifestBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(b)) > MaxManifestBytes {
				return nil, errors.New("embedded manifest.json exceeds size limit")
			}
			totalBytes += int64(len(b))
			out.ManifestBytes = b
		case base == "manifest.json.sig":
			b, err := io.ReadAll(io.LimitReader(tr, MaxSignatureBytes+1))
			if err != nil {
				return nil, err
			}
			if int64(len(b)) > MaxSignatureBytes {
				return nil, errors.New("embedded manifest.json.sig exceeds size limit")
			}
			totalBytes += int64(len(b))
			out.SigBytes = b
		}
	}

	if out.ServerBinaryPath == "" {
		return nil, errors.New("release archive does not contain opshub-server binary")
	}
	return out, nil
}

func extractLimitedFile(r io.Reader, dst string, mode os.FileMode, maxBytes int64) (int64, error) {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, maxBytes+1))
	if err != nil {
		_ = f.Close()
		_ = os.Remove(dst)
		return 0, err
	}
	if n > maxBytes {
		_ = f.Close()
		_ = os.Remove(dst)
		return 0, fmt.Errorf("extracted file %s exceeds limit", filepath.Base(dst))
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, err
	}
	return n, f.Close()
}

// Keep domain imported cleanly for any manifest helpers.
var _ = domain.StateIdle
