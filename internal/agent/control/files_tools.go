package control

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const (
	// BuiltinFileOpsCmd is the reserved argv[0] sentinel used by opshub-server
	// over AgentControlService.Exec to invoke pure-Go, shell-free agent file
	// power-tools without changing the frozen control.proto wire contract.
	BuiltinFileOpsCmd = "__opshub_hostops_fileops__"

	DefaultTrashDir            = "/var/lib/opshub/trash"
	DefaultFileOpTimeout       = 300 * time.Second
	MaxFileOpTimeout           = 3600 * time.Second
	DefaultExtractMaxBytes     = uint64(4) << 30 // 4 GiB
	DefaultExtractMaxEntries   = uint32(100_000)
	DefaultSearchMaxDepth      = uint32(10)
	DefaultSearchMaxResults    = uint32(200)
	MaxSearchResultsCap        = uint32(2000)
	DefaultSearchMaxFileBytes  = uint64(4) << 20 // 4 MiB
	DefaultSearchTimeout       = 60 * time.Second
	MaxSearchLinePreviewBytes  = 256
	DefaultDownloadMaxBytes    = uint64(2) << 30 // 2 GiB
	DefaultDownloadMaxRedirect = uint32(5)
	MaxDownloadRedirectsCap    = uint32(10)
)

// ---- Wire DTOs for BuiltinFileOpsCmd ----

type CompressRequest struct {
	SourcePaths     []string `json:"source_paths"`
	DestinationPath string   `json:"destination_path"`
	Format          string   `json:"format"` // "zip" | "tar.gz"
	TimeoutSeconds  uint32   `json:"timeout_seconds,omitempty"`
}

type CompressResponse struct {
	DestinationPath string `json:"destination_path"`
	Format          string `json:"format"`
	BytesWritten    int64  `json:"bytes_written"`
	EntriesCount    uint32 `json:"entries_count"`
}

type ExtractRequest struct {
	ArchivePath      string `json:"archive_path"`
	DestinationDir   string `json:"destination_dir"`
	Overwrite        bool   `json:"overwrite,omitempty"`
	MaxExpandedBytes uint64 `json:"max_expanded_bytes,omitempty"`
	MaxEntries       uint32 `json:"max_entries,omitempty"`
	TimeoutSeconds   uint32 `json:"timeout_seconds,omitempty"`
}

type ExtractResponse struct {
	DestinationDir string `json:"destination_dir"`
	EntriesCount   uint32 `json:"entries_count"`
	ExpandedBytes  uint64 `json:"expanded_bytes"`
}

type CopyMoveRequest struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
}

type CopyMoveResponse struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type SearchRequest struct {
	RootDir        string   `json:"root_dir"`
	NamePattern    string   `json:"name_pattern,omitempty"`
	ContentQuery   string   `json:"content_query,omitempty"`
	IsRegex        bool     `json:"is_regex,omitempty"`
	CaseSensitive  bool     `json:"case_sensitive,omitempty"`
	MaxDepth       uint32   `json:"max_depth,omitempty"`
	MaxResults     uint32   `json:"max_results,omitempty"`
	MaxFileBytes   uint64   `json:"max_file_bytes,omitempty"`
	ExcludeGlobs   []string `json:"exclude_globs,omitempty"`
	FollowSymlinks bool     `json:"follow_symlinks,omitempty"`
	TimeoutSeconds uint32   `json:"timeout_seconds,omitempty"`
}

type SearchHit struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Size        int64  `json:"size"`
	IsDir       bool   `json:"is_dir"`
	ModTime     int64  `json:"mod_time"`
	LineNumber  uint32 `json:"line_number,omitempty"`
	LinePreview string `json:"line_preview,omitempty"`
}

type SearchResponse struct {
	RootDir   string      `json:"root_dir"`
	Hits      []SearchHit `json:"hits"`
	Truncated bool        `json:"truncated"`
}

type DownloadURLRequest struct {
	URL             string `json:"url"`
	DestinationPath string `json:"destination_path"`
	Overwrite       bool   `json:"overwrite,omitempty"`
	MaxBytes        uint64 `json:"max_bytes,omitempty"`
	ExpectedSHA256  string `json:"expected_sha256,omitempty"`
	MaxRedirects    uint32 `json:"max_redirects,omitempty"`
	TimeoutSeconds  uint32 `json:"timeout_seconds,omitempty"`
}

type DownloadURLResponse struct {
	DestinationPath string `json:"destination_path"`
	BytesWritten    uint64 `json:"bytes_written"`
	SHA256          string `json:"sha256"`
	FinalURL        string `json:"final_url"`
}

type TrashItemSpec struct {
	ID   string `json:"id"`
	Path string `json:"path"`
}

type TrashFilesRequest struct {
	Items []TrashItemSpec `json:"items"`
}

type TrashItemResult struct {
	ID           string `json:"id"`
	OriginalPath string `json:"original_path"`
	TrashPath    string `json:"trash_path"`
	IsDir        bool   `json:"is_dir"`
	SizeBytes    int64  `json:"size_bytes"`
}

type TrashFilesResponse struct {
	Items []TrashItemResult `json:"items"`
}

type RestoreTrashRequest struct {
	TrashPath    string `json:"trash_path"`
	OriginalPath string `json:"original_path"`
	Overwrite    bool   `json:"overwrite,omitempty"`
}

type RestoreTrashResponse struct {
	RestoredPath string `json:"restored_path"`
}

type DeleteTrashRequest struct {
	TrashPaths []string `json:"trash_paths"`
}

type DeleteTrashResponse struct {
	RemovedCount uint32 `json:"removed_count"`
	FreedBytes   uint64 `json:"freed_bytes"`
}

// ValidateTrashDir checks that a custom recycle-bin directory is a clean,
// absolute, non-protected path. Empty input means "use default".
func ValidateTrashDir(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", status.Error(codes.InvalidArgument, "trash dir must not contain control characters")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", status.Errorf(codes.InvalidArgument, "trash dir %q must be an absolute path", trimmed)
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", status.Errorf(codes.InvalidArgument, "trash dir %q must not contain '..'", trimmed)
		}
	}
	clean := filepath.Clean(trimmed)
	if err := checkProtectedPath(clean); err != nil {
		return "", status.Errorf(codes.InvalidArgument, "trash dir %q cannot be a protected system path", clean)
	}
	return clean, nil
}

func (s *Service) trashBaseDir() string {
	if s != nil && strings.TrimSpace(s.trashDir) != "" {
		return filepath.Clean(s.trashDir)
	}
	if envDir := strings.TrimSpace(os.Getenv("OPSHUB_TRASH_DIR")); envDir != "" {
		if clean, err := ValidateTrashDir(envDir); err == nil && clean != "" {
			return clean
		}
	}
	return DefaultTrashDir
}

func boundedTimeout(seconds uint32, def time.Duration) time.Duration {
	if seconds == 0 {
		return def
	}
	d := time.Duration(seconds) * time.Second
	if d > MaxFileOpTimeout {
		return MaxFileOpTimeout
	}
	return d
}

// execBuiltinFileOp handles BuiltinFileOpsCmd invocations over Exec.
func (s *Service) execBuiltinFileOp(stream agentv1.AgentControlService_ExecServer, op string, stdin []byte, timeoutSeconds uint32) error {
	ctx := stream.Context()
	if timeoutSeconds > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, boundedTimeout(timeoutSeconds, DefaultFileOpTimeout))
		defer cancel()
	}

	var (
		out any
		err error
	)
	switch op {
	case "resolve_executable":
		var req struct {
			Name string `json:"name"`
		}
		if len(stdin) == 0 {
			req.Name = "nginx"
		} else if json.Unmarshal(stdin, &req) != nil {
			return status.Error(codes.InvalidArgument, "invalid executable lookup")
		}
		if req.Name != "nginx" {
			return status.Error(codes.InvalidArgument, "only nginx lookup is supported")
		}
		p, lookupErr := resolveExecutable(req.Name, "", terminalEnv())
		if lookupErr != nil {
			return execStartStatus(lookupErr)
		}
		out = map[string]string{"path": p}
	case "compress":
		var req CompressRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid compress request: %v", uerr)
		}
		out, err = s.CompressFiles(ctx, req)
	case "extract":
		var req ExtractRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid extract request: %v", uerr)
		}
		out, err = s.ExtractArchive(ctx, req)
	case "copy":
		var req CopyMoveRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid copy request: %v", uerr)
		}
		out, err = s.CopyPath(ctx, req)
	case "move":
		var req CopyMoveRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid move request: %v", uerr)
		}
		out, err = s.MovePath(ctx, req)
	case "search":
		var req SearchRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid search request: %v", uerr)
		}
		out, err = s.SearchFiles(ctx, req)
	case "download_url":
		var req DownloadURLRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid download_url request: %v", uerr)
		}
		out, err = s.DownloadURL(ctx, req)
	case "trash":
		var req TrashFilesRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid trash request: %v", uerr)
		}
		out, err = s.TrashFiles(ctx, req)
	case "restore_trash":
		var req RestoreTrashRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid restore_trash request: %v", uerr)
		}
		out, err = s.RestoreTrash(ctx, req)
	case "delete_trash":
		var req DeleteTrashRequest
		if uerr := json.Unmarshal(stdin, &req); uerr != nil {
			return status.Errorf(codes.InvalidArgument, "invalid delete_trash request: %v", uerr)
		}
		out, err = s.DeleteTrash(ctx, req)
	default:
		return status.Errorf(codes.InvalidArgument, "unknown builtin file op %q", op)
	}

	if err != nil {
		return toStatus(err)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return status.Errorf(codes.Internal, "marshal file op response: %v", err)
	}
	if err := stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_Stdout{Stdout: encoded}}); err != nil {
		return err
	}
	return stream.Send(&agentv1.ExecResponse{Payload: &agentv1.ExecResponse_ExitCode{ExitCode: 0}})
}

// ---- 1. CompressFiles ----

func normalizeArchiveFormat(format, dest string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	lowerDest := strings.ToLower(dest)
	if f == "" {
		switch {
		case strings.HasSuffix(lowerDest, ".zip"):
			f = "zip"
		case strings.HasSuffix(lowerDest, ".tar.gz") || strings.HasSuffix(lowerDest, ".tgz"):
			f = "tar.gz"
		}
	}
	switch f {
	case "zip":
		if !strings.HasSuffix(lowerDest, ".zip") {
			return "", status.Error(codes.InvalidArgument, "zip destination must end with .zip")
		}
		return "zip", nil
	case "tar.gz", "tgz":
		if !strings.HasSuffix(lowerDest, ".tar.gz") && !strings.HasSuffix(lowerDest, ".tgz") {
			return "", status.Error(codes.InvalidArgument, "tar.gz destination must end with .tar.gz or .tgz")
		}
		return "tar.gz", nil
	default:
		return "", status.Errorf(codes.InvalidArgument, "unsupported archive format %q (allowed: zip, tar.gz)", format)
	}
}

func (s *Service) CompressFiles(ctx context.Context, req CompressRequest) (*CompressResponse, error) {
	if len(req.SourcePaths) == 0 {
		return nil, status.Error(codes.InvalidArgument, "source_paths required")
	}
	dest, err := absPath(req.DestinationPath)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(dest); err != nil {
		return nil, err
	}
	format, err := normalizeArchiveFormat(req.Format, dest)
	if err != nil {
		return nil, err
	}

	sources := make([]string, 0, len(req.SourcePaths))
	for _, raw := range req.SourcePaths {
		src, err := absPath(raw)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(src); err != nil {
			return nil, toStatus(err)
		}
		sources = append(sources, src)
	}

	ctx, cancel := context.WithTimeout(ctx, boundedTimeout(req.TimeoutSeconds, DefaultFileOpTimeout))
	defer cancel()

	destDir := filepath.Dir(dest)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, toStatus(err)
	}
	tmp, err := os.CreateTemp(destDir, ".opshub-archive-*")
	if err != nil {
		return nil, toStatus(err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	var entries uint32
	switch format {
	case "zip":
		entries, err = writeZipArchive(ctx, tmp, sources)
	case "tar.gz":
		entries, err = writeTarGzArchive(ctx, tmp, sources)
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, status.Error(codes.DeadlineExceeded, "compression timed out")
		}
		return nil, toStatus(err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return nil, toStatus(err)
	}
	if err := tmp.Close(); err != nil {
		return nil, toStatus(err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return nil, toStatus(err)
	}
	committed = true

	fi, err := os.Stat(dest)
	if err != nil {
		return nil, toStatus(err)
	}
	return &CompressResponse{
		DestinationPath: dest,
		Format:          format,
		BytesWritten:    fi.Size(),
		EntriesCount:    entries,
	}, nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

func writeZipArchive(ctx context.Context, out io.Writer, sources []string) (uint32, error) {
	zw := zip.NewWriter(out)
	var count uint32
	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil // never dereference symlinks into external trees
			}
			rel, err := filepath.Rel(baseParent, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			fi, err := d.Info()
			if err != nil {
				return err
			}
			hdr, err := zip.FileInfoHeader(fi)
			if err != nil {
				return err
			}
			hdr.Name = rel
			if d.IsDir() {
				if !strings.HasSuffix(hdr.Name, "/") {
					hdr.Name += "/"
				}
				hdr.Method = zip.Store
				if _, err := zw.CreateHeader(hdr); err != nil {
					return err
				}
				count++
				return nil
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			hdr.Method = zip.Deflate
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, cerr := copyWithContext(ctx, w, f)
			_ = f.Close()
			if cerr != nil {
				return cerr
			}
			count++
			return nil
		})
		if err != nil {
			_ = zw.Close()
			return count, err
		}
	}
	if err := zw.Close(); err != nil {
		return count, err
	}
	return count, nil
}

func writeTarGzArchive(ctx context.Context, out io.Writer, sources []string) (uint32, error) {
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	var count uint32
	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.WalkDir(src, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return nil // never dereference symlinks into external trees
			}
			rel, err := filepath.Rel(baseParent, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			fi, err := d.Info()
			if err != nil {
				return err
			}
			if !d.IsDir() && !fi.Mode().IsRegular() {
				return nil
			}
			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if fi.Mode().IsRegular() {
				f, err := os.Open(p)
				if err != nil {
					return err
				}
				_, cerr := copyWithContext(ctx, tw, f)
				_ = f.Close()
				if cerr != nil {
					return cerr
				}
			}
			count++
			return nil
		})
		if err != nil {
			_ = tw.Close()
			_ = gz.Close()
			return count, err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return count, err
	}
	if err := gz.Close(); err != nil {
		return count, err
	}
	return count, nil
}

// ---- 2. ExtractArchive (Zip-Slip, Symlink/Hardlink Escape, Zip-Bomb, MaxEntries) ----

// sanitizeArchiveEntryPath validates an archive member name against Zip-Slip
// traversal, absolute paths, drive prefixes, backslashes, and NUL bytes.
func sanitizeArchiveEntryPath(rawName, realDestDir string) (string, error) {
	if rawName == "" || strings.ContainsRune(rawName, '\x00') {
		return "", status.Error(codes.PermissionDenied, "archive entry contains empty or NUL path")
	}
	normalized := strings.ReplaceAll(rawName, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return "", status.Errorf(codes.PermissionDenied, "archive entry uses absolute path %q (zip-slip)", rawName)
	}
	// Reject Windows drive prefix like "C:/..."
	if len(normalized) >= 2 && normalized[1] == ':' {
		return "", status.Errorf(codes.PermissionDenied, "archive entry uses drive prefix %q (zip-slip)", rawName)
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return "", status.Errorf(codes.PermissionDenied, "archive entry %q contains parent traversal (zip-slip)", rawName)
		}
	}
	cleaned := path.Clean(normalized)
	if cleaned == "." {
		return realDestDir, nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", status.Errorf(codes.PermissionDenied, "archive entry %q escapes destination directory (zip-slip)", rawName)
	}
	target := filepath.Join(realDestDir, filepath.FromSlash(cleaned))
	if !isWithinRoot(filepath.Clean(target), realDestDir) {
		return "", status.Errorf(codes.PermissionDenied, "archive entry %q escapes destination directory (zip-slip)", rawName)
	}
	return target, nil
}

// validateArchiveLinkTarget ensures a symlink or hardlink target cannot escape realDestDir.
func validateArchiveLinkTarget(linkPath, linkTarget, realDestDir string, isHardlink bool) error {
	if linkTarget == "" || strings.ContainsRune(linkTarget, '\x00') {
		return status.Error(codes.PermissionDenied, "archive link target is empty or contains NUL")
	}
	normTarget := strings.ReplaceAll(linkTarget, "\\", "/")
	var candidate string
	if isHardlink {
		// Hardlink target in tar is relative to archive root.
		var err error
		candidate, err = sanitizeArchiveEntryPath(normTarget, realDestDir)
		if err != nil {
			return status.Errorf(codes.PermissionDenied, "archive hardlink target %q escapes destination directory", linkTarget)
		}
	} else {
		if strings.HasPrefix(normTarget, "/") {
			return status.Errorf(codes.PermissionDenied, "archive symlink target %q is absolute and forbidden", linkTarget)
		}
		candidate = filepath.Clean(filepath.Join(filepath.Dir(linkPath), filepath.FromSlash(normTarget)))
		if !isWithinRoot(candidate, realDestDir) {
			return status.Errorf(codes.PermissionDenied, "archive symlink target %q escapes destination directory", linkTarget)
		}
	}
	resolved, err := resolveRealPath(candidate)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "archive link target %q could not be resolved safely: %v", linkTarget, err)
	}
	if !isWithinRoot(resolved, realDestDir) {
		return status.Errorf(codes.PermissionDenied, "archive link target %q resolves outside destination directory", linkTarget)
	}
	return nil
}

// ensureSafeParentInsideDest verifies that target's parent directory (after resolving
// all symlinks) stays strictly inside realDestDir before creating/writing target.
func ensureSafeParentInsideDest(target, realDestDir string) error {
	parent := filepath.Dir(target)
	resolvedParent, err := resolveRealPath(parent)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "failed to verify archive parent %q: %v", parent, err)
	}
	if !isWithinRoot(resolvedParent, realDestDir) {
		return status.Errorf(codes.PermissionDenied, "archive parent %q escapes destination via symlink", parent)
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return toStatus(err)
	}
	// Re-verify after MkdirAll.
	resolvedAfter, err := resolveRealPath(parent)
	if err != nil || !isWithinRoot(resolvedAfter, realDestDir) {
		return status.Errorf(codes.PermissionDenied, "archive parent %q escapes destination via symlink", parent)
	}
	return nil
}

func (s *Service) ExtractArchive(ctx context.Context, req ExtractRequest) (*ExtractResponse, error) {
	archivePath, err := absPath(req.ArchivePath)
	if err != nil {
		return nil, err
	}
	destDir, err := absPath(req.DestinationDir)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(destDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, toStatus(err)
	}
	realDest, err := resolveRealPath(destDir)
	if err != nil {
		return nil, toStatus(err)
	}
	if err := checkProtectedPath(realDest); err != nil {
		return nil, err
	}

	maxBytes := req.MaxExpandedBytes
	if maxBytes == 0 {
		maxBytes = DefaultExtractMaxBytes
	}
	maxEntries := req.MaxEntries
	if maxEntries == 0 {
		maxEntries = DefaultExtractMaxEntries
	}

	ctx, cancel := context.WithTimeout(ctx, boundedTimeout(req.TimeoutSeconds, DefaultFileOpTimeout))
	defer cancel()

	lower := strings.ToLower(archivePath)
	var (
		entries  uint32
		expanded uint64
	)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		entries, expanded, err = extractZip(ctx, archivePath, realDest, req.Overwrite, maxEntries, maxBytes)
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		entries, expanded, err = extractTarGz(ctx, archivePath, realDest, req.Overwrite, maxEntries, maxBytes)
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported archive extension for %q (supported: .zip, .tar.gz, .tgz)", filepath.Base(archivePath))
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, status.Error(codes.DeadlineExceeded, "extraction timed out")
		}
		return nil, toStatus(err)
	}
	return &ExtractResponse{
		DestinationDir: destDir,
		EntriesCount:   entries,
		ExpandedBytes:  expanded,
	}, nil
}

func extractZip(ctx context.Context, archivePath, realDest string, overwrite bool, maxEntries uint32, maxBytes uint64) (uint32, uint64, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return 0, 0, toStatus(err)
	}
	defer zr.Close()

	var (
		entries  uint32
		expanded uint64
	)
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return entries, expanded, err
		}
		entries++
		if entries > maxEntries {
			return entries, expanded, status.Errorf(codes.ResourceExhausted, "archive exceeds max_entries limit (%d)", maxEntries)
		}
		target, err := sanitizeArchiveEntryPath(f.Name, realDest)
		if err != nil {
			return entries, expanded, err
		}
		if target == realDest {
			continue
		}
		if err := ensureSafeParentInsideDest(target, realDest); err != nil {
			return entries, expanded, err
		}
		mode := f.Mode()
		if mode&fs.ModeSymlink != 0 {
			rc, err := f.Open()
			if err != nil {
				return entries, expanded, err
			}
			linkBytes, rerr := io.ReadAll(io.LimitReader(rc, 4096))
			_ = rc.Close()
			if rerr != nil {
				return entries, expanded, rerr
			}
			linkTarget := strings.TrimSpace(string(linkBytes))
			if err := validateArchiveLinkTarget(target, linkTarget, realDest, false); err != nil {
				return entries, expanded, err
			}
			if _, lerr := os.Lstat(target); lerr == nil {
				if !overwrite {
					return entries, expanded, status.Errorf(codes.AlreadyExists, "%s already exists", target)
				}
				_ = os.Remove(target)
			}
			if err := os.Symlink(linkTarget, target); err != nil {
				return entries, expanded, toStatus(err)
			}
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return entries, expanded, toStatus(err)
			}
			continue
		}
		if lfi, lerr := os.Lstat(target); lerr == nil {
			if lfi.Mode()&fs.ModeSymlink != 0 {
				return entries, expanded, status.Errorf(codes.PermissionDenied, "refusing to overwrite symlink %s during extract", target)
			}
			if !overwrite {
				return entries, expanded, status.Errorf(codes.AlreadyExists, "%s already exists", target)
			}
		}
		rc, err := f.Open()
		if err != nil {
			return entries, expanded, err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		n, werr := writeExtractedFile(ctx, target, rc, perm, maxBytes-expanded)
		_ = rc.Close()
		if werr != nil {
			return entries, expanded, werr
		}
		expanded += n
	}
	return entries, expanded, nil
}

func extractTarGz(ctx context.Context, archivePath, realDest string, overwrite bool, maxEntries uint32, maxBytes uint64) (uint32, uint64, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, 0, toStatus(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, status.Errorf(codes.InvalidArgument, "invalid gzip archive: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	var (
		entries  uint32
		expanded uint64
	)
	for {
		if err := ctx.Err(); err != nil {
			return entries, expanded, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return entries, expanded, status.Errorf(codes.InvalidArgument, "invalid tar archive: %v", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		entries++
		if entries > maxEntries {
			return entries, expanded, status.Errorf(codes.ResourceExhausted, "archive exceeds max_entries limit (%d)", maxEntries)
		}
		target, err := sanitizeArchiveEntryPath(hdr.Name, realDest)
		if err != nil {
			return entries, expanded, err
		}
		if target == realDest {
			continue
		}
		if err := ensureSafeParentInsideDest(target, realDest); err != nil {
			return entries, expanded, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return entries, expanded, toStatus(err)
			}
		case tar.TypeSymlink:
			if err := validateArchiveLinkTarget(target, hdr.Linkname, realDest, false); err != nil {
				return entries, expanded, err
			}
			if _, lerr := os.Lstat(target); lerr == nil {
				if !overwrite {
					return entries, expanded, status.Errorf(codes.AlreadyExists, "%s already exists", target)
				}
				_ = os.Remove(target)
			}
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return entries, expanded, toStatus(err)
			}
		case tar.TypeLink:
			if err := validateArchiveLinkTarget(target, hdr.Linkname, realDest, true); err != nil {
				return entries, expanded, err
			}
			linkTarget, _ := sanitizeArchiveEntryPath(hdr.Linkname, realDest)
			if _, lerr := os.Lstat(target); lerr == nil {
				if !overwrite {
					return entries, expanded, status.Errorf(codes.AlreadyExists, "%s already exists", target)
				}
				_ = os.Remove(target)
			}
			if err := os.Link(linkTarget, target); err != nil {
				return entries, expanded, toStatus(err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if lfi, lerr := os.Lstat(target); lerr == nil {
				if lfi.Mode()&fs.ModeSymlink != 0 {
					return entries, expanded, status.Errorf(codes.PermissionDenied, "refusing to overwrite symlink %s during extract", target)
				}
				if !overwrite {
					return entries, expanded, status.Errorf(codes.AlreadyExists, "%s already exists", target)
				}
			}
			perm := fs.FileMode(hdr.Mode) & fs.ModePerm
			if perm == 0 {
				perm = 0o644
			}
			n, werr := writeExtractedFile(ctx, target, tr, perm, maxBytes-expanded)
			if werr != nil {
				return entries, expanded, werr
			}
			expanded += n
		default:
			// Reject device nodes, FIFOs, etc.
			return entries, expanded, status.Errorf(codes.PermissionDenied, "unsupported tar entry type %q", hdr.Typeflag)
		}
	}
	return entries, expanded, nil
}

func writeExtractedFile(ctx context.Context, target string, src io.Reader, perm fs.FileMode, remaining uint64) (uint64, error) {
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return 0, toStatus(err)
	}
	limit := int64(remaining)
	if remaining >= uint64(1<<62) {
		limit = 1 << 62
	}
	lr := io.LimitReader(src, limit+1)
	n, cerr := copyWithContext(ctx, out, lr)
	closeErr := out.Close()
	if cerr != nil {
		_ = os.Remove(target)
		return 0, cerr
	}
	if uint64(n) > remaining {
		_ = os.Remove(target)
		return 0, status.Error(codes.ResourceExhausted, "archive exceeds max_expanded_bytes limit")
	}
	if closeErr != nil {
		_ = os.Remove(target)
		return 0, toStatus(closeErr)
	}
	return uint64(n), nil
}

// ---- 3. CopyPath & MovePath ----

func (s *Service) CopyPath(ctx context.Context, req CopyMoveRequest) (*CopyMoveResponse, error) {
	from, err := absPath(req.From)
	if err != nil {
		return nil, err
	}
	to, err := absPath(req.To)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(from); err != nil {
		return nil, err
	}
	if err := checkProtectedPath(to); err != nil {
		return nil, err
	}
	srcInfo, err := os.Lstat(from)
	if err != nil {
		return nil, toStatus(err)
	}
	realFrom, _ := resolveRealPath(from)
	realTo, _ := resolveRealPath(to)
	if srcInfo.IsDir() && realFrom != "" && realTo != "" && isWithinRoot(realTo, realFrom) {
		return nil, status.Error(codes.InvalidArgument, "cannot copy a directory into itself")
	}
	if _, err := os.Lstat(to); err == nil {
		if !req.Overwrite {
			return nil, status.Errorf(codes.AlreadyExists, "%s already exists", to)
		}
		if err := checkProtectedPath(to); err != nil {
			return nil, err
		}
	}
	if err := copyRecursive(ctx, from, to, req.Overwrite); err != nil {
		return nil, toStatus(err)
	}
	return &CopyMoveResponse{From: from, To: to}, nil
}

func (s *Service) MovePath(ctx context.Context, req CopyMoveRequest) (*CopyMoveResponse, error) {
	from, err := absPath(req.From)
	if err != nil {
		return nil, err
	}
	to, err := absPath(req.To)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(from); err != nil {
		return nil, err
	}
	if err := checkProtectedPath(to); err != nil {
		return nil, err
	}
	srcInfo, err := os.Lstat(from)
	if err != nil {
		return nil, toStatus(err)
	}
	realFrom, _ := resolveRealPath(from)
	realTo, _ := resolveRealPath(to)
	if srcInfo.IsDir() && realFrom != "" && realTo != "" && isWithinRoot(realTo, realFrom) {
		return nil, status.Error(codes.InvalidArgument, "cannot move a directory into itself")
	}
	if _, err := os.Lstat(to); err == nil {
		if !req.Overwrite {
			return nil, status.Errorf(codes.AlreadyExists, "%s already exists", to)
		}
		if err := os.RemoveAll(to); err != nil {
			return nil, toStatus(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return nil, toStatus(err)
	}
	if err := os.Rename(from, to); err != nil {
		if isCrossDeviceErr(err) {
			if cerr := copyRecursive(ctx, from, to, true); cerr != nil {
				return nil, toStatus(cerr)
			}
			if rerr := os.RemoveAll(from); rerr != nil {
				return nil, toStatus(rerr)
			}
		} else {
			return nil, toStatus(err)
		}
	}
	return &CopyMoveResponse{From: from, To: to}, nil
}

func isCrossDeviceErr(err error) bool {
	return errors.Is(err, syscall.EXDEV)
}

func copyRecursive(ctx context.Context, src, dst string, overwrite bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkProtectedPath(dst); err != nil {
		return err
	}
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(dst); err == nil {
			if !overwrite {
				return status.Errorf(codes.AlreadyExists, "%s already exists", dst)
			}
			_ = os.Remove(dst)
		}
		return os.Symlink(target, dst)
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyRecursive(ctx, filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), overwrite); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return status.Errorf(codes.FailedPrecondition, "cannot copy non-regular file %s", src)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".opshub-copy-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := copyWithContext(ctx, tmp, in); err != nil {
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

// ---- 4. SearchFiles ----

func (s *Service) SearchFiles(ctx context.Context, req SearchRequest) (*SearchResponse, error) {
	root, err := absPath(req.RootDir)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(root)
	if err != nil {
		return nil, toStatus(err)
	}
	if !fi.IsDir() {
		return nil, status.Error(codes.FailedPrecondition, "root_dir must be a directory")
	}
	if req.NamePattern == "" && req.ContentQuery == "" {
		return nil, status.Error(codes.InvalidArgument, "name_pattern or content_query is required")
	}

	maxDepth := req.MaxDepth
	if maxDepth == 0 {
		maxDepth = DefaultSearchMaxDepth
	}
	maxResults := req.MaxResults
	if maxResults == 0 {
		maxResults = DefaultSearchMaxResults
	}
	if maxResults > MaxSearchResultsCap {
		maxResults = MaxSearchResultsCap
	}
	maxFileBytes := req.MaxFileBytes
	if maxFileBytes == 0 {
		maxFileBytes = DefaultSearchMaxFileBytes
	}

	var contentRe *regexp.Regexp
	contentNeedle := req.ContentQuery
	if req.ContentQuery != "" {
		if req.IsRegex {
			pattern := req.ContentQuery
			if !req.CaseSensitive {
				pattern = "(?i)" + pattern
			}
			contentRe, err = regexp.Compile(pattern)
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid content regex: %v", err)
			}
		} else if !req.CaseSensitive {
			contentNeedle = strings.ToLower(contentNeedle)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, boundedTimeout(req.TimeoutSeconds, DefaultSearchTimeout))
	defer cancel()

	hits := make([]SearchHit, 0)
	truncated := false
	visitedDirs := map[string]bool{}

	var walk func(dir string, depth uint32) error
	walk = func(dir string, depth uint32) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if realDir, rerr := filepath.EvalSymlinks(dir); rerr == nil {
			if visitedDirs[realDir] {
				return nil
			}
			visitedDirs[realDir] = true
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil // skip unreadable subdirectories
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if uint32(len(hits)) >= maxResults {
				truncated = true
				return nil
			}
			name := entry.Name()
			full := filepath.Join(dir, name)
			rel, _ := filepath.Rel(root, full)
			relSlash := filepath.ToSlash(rel)

			if matchesAnyGlob(name, relSlash, req.ExcludeGlobs) {
				continue
			}

			isSymlink := entry.Type()&fs.ModeSymlink != 0
			if isSymlink && !req.FollowSymlinks {
				continue
			}

			var info fs.FileInfo
			if isSymlink {
				info, err = os.Stat(full)
			} else {
				info, err = entry.Info()
			}
			if err != nil {
				continue
			}

			if info.IsDir() {
				if req.ContentQuery == "" && matchesNamePattern(name, req.NamePattern, req.CaseSensitive) {
					hits = append(hits, SearchHit{
						Name:    name,
						Path:    full,
						Size:    info.Size(),
						IsDir:   true,
						ModTime: info.ModTime().Unix(),
					})
				}
				if depth < maxDepth {
					if err := walk(full, depth+1); err != nil {
						return err
					}
				}
				continue
			}

			if req.NamePattern != "" && !matchesNamePattern(name, req.NamePattern, req.CaseSensitive) {
				continue
			}

			if req.ContentQuery == "" {
				hits = append(hits, SearchHit{
					Name:    name,
					Path:    full,
					Size:    info.Size(),
					IsDir:   false,
					ModTime: info.ModTime().Unix(),
				})
				continue
			}

			if !info.Mode().IsRegular() || uint64(info.Size()) > maxFileBytes {
				continue
			}
			matchedHits, hitTrunc, serr := searchFileContent(ctx, full, name, info, contentRe, contentNeedle, req.CaseSensitive, int(maxResults)-len(hits))
			if serr != nil {
				if errors.Is(serr, context.DeadlineExceeded) || errors.Is(serr, context.Canceled) {
					return serr
				}
				continue
			}
			hits = append(hits, matchedHits...)
			if hitTrunc || uint32(len(hits)) >= maxResults {
				truncated = true
				return nil
			}
		}
		return nil
	}

	if err := walk(root, 0); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			truncated = true
		} else {
			return nil, toStatus(err)
		}
	}
	return &SearchResponse{
		RootDir:   root,
		Hits:      hits,
		Truncated: truncated,
	}, nil
}

func matchesAnyGlob(name, relSlash string, globs []string) bool {
	for _, g := range globs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if ok, _ := filepath.Match(g, name); ok {
			return true
		}
		if ok, _ := path.Match(g, relSlash); ok {
			return true
		}
	}
	return false
}

func matchesNamePattern(name, pattern string, caseSensitive bool) bool {
	if pattern == "" {
		return true
	}
	n, p := name, pattern
	if !caseSensitive {
		n = strings.ToLower(n)
		p = strings.ToLower(p)
	}
	if strings.ContainsAny(p, "*?[") {
		ok, err := filepath.Match(p, n)
		return err == nil && ok
	}
	return strings.Contains(n, p)
}

func searchFileContent(ctx context.Context, full, name string, info fs.FileInfo, re *regexp.Regexp, needle string, caseSensitive bool, limit int) ([]SearchHit, bool, error) {
	if limit <= 0 {
		return nil, true, nil
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	// Quick binary check on first 8 KiB.
	br := bufio.NewReaderSize(f, 32*1024)
	peek, _ := br.Peek(8192)
	if bytes.IndexByte(peek, 0) >= 0 {
		return nil, false, nil
	}

	scanner := bufio.NewScanner(br)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var (
		lineNo uint32
		hits   []SearchHit
	)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return hits, true, err
		}
		lineNo++
		line := scanner.Text()
		matched := false
		if re != nil {
			matched = re.MatchString(line)
		} else if caseSensitive {
			matched = strings.Contains(line, needle)
		} else {
			matched = strings.Contains(strings.ToLower(line), needle)
		}
		if !matched {
			continue
		}
		preview := line
		if len(preview) > MaxSearchLinePreviewBytes {
			preview = preview[:MaxSearchLinePreviewBytes]
		}
		hits = append(hits, SearchHit{
			Name:        name,
			Path:        full,
			Size:        info.Size(),
			IsDir:       false,
			ModTime:     info.ModTime().Unix(),
			LineNumber:  lineNo,
			LinePreview: preview,
		})
		if len(hits) >= limit {
			return hits, true, nil
		}
	}
	return hits, false, nil
}

// ---- 5. DownloadURL (Strict SSRF Defense) ----

var extraBlockedPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",       // "this" network
		"10.0.0.0/8",      // RFC1918
		"100.64.0.0/10",   // CGNAT (RFC6598)
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
		"172.16.0.0/12",   // RFC1918
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"192.168.0.0/16",  // RFC1918
		"198.18.0.0/15",   // Benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved / broadcast
		"::/128",          // Unspecified
		"::1/128",         // Loopback
		"100::/64",        // Discard-only
		"fc00::/7",        // IPv6 Unique Local
		"fe80::/10",       // IPv6 Link-Local
		"ff00::/8",        // IPv6 Multicast
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

// ValidateSSRFIP rejects loopback, RFC1918 private, link-local, cloud metadata
// (169.254.169.254), CGNAT, multicast, unspecified, and reserved IP addresses
// (including IPv4-mapped IPv6 forms).
func ValidateSSRFIP(addr netip.Addr) error {
	if !addr.IsValid() {
		return status.Error(codes.PermissionDenied, "SSRF blocked: invalid IP address")
	}
	unmapped := addr.Unmap()
	if unmapped.IsLoopback() ||
		unmapped.IsPrivate() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsMulticast() ||
		unmapped.IsUnspecified() ||
		unmapped.IsInterfaceLocalMulticast() {
		return status.Errorf(codes.PermissionDenied, "SSRF blocked: access to private/internal IP %s is forbidden", unmapped.String())
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(unmapped) {
			return status.Errorf(codes.PermissionDenied, "SSRF blocked: access to reserved/internal IP %s is forbidden", unmapped.String())
		}
	}
	return nil
}

// ValidateDownloadURL validates URL syntax, scheme (http/https only), and
// resolves the host to verify no IP falls in a blocked SSRF range.
func ValidateDownloadURL(ctx context.Context, rawURL string, lookup func(context.Context, string) ([]netip.Addr, error)) (*url.URL, []netip.Addr, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, nil, status.Errorf(codes.InvalidArgument, "invalid download URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, nil, status.Errorf(codes.InvalidArgument, "unsupported URL scheme %q (only http and https allowed)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, nil, status.Error(codes.InvalidArgument, "URL missing hostname")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || lowerHost == "metadata.google.internal" {
		return nil, nil, status.Errorf(codes.PermissionDenied, "SSRF blocked: hostname %q is forbidden", host)
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if err := ValidateSSRFIP(ip); err != nil {
			return nil, nil, err
		}
		return u, []netip.Addr{ip.Unmap()}, nil
	}

	if lookup == nil {
		lookup = func(c context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(c, "ip", h)
		}
	}
	addrs, err := lookup(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, nil, status.Errorf(codes.FailedPrecondition, "failed to resolve host %q: %v", host, err)
	}
	valid := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if err := ValidateSSRFIP(a); err != nil {
			return nil, nil, err
		}
		valid = append(valid, a.Unmap())
	}
	return u, valid, nil
}

func (s *Service) DownloadURL(ctx context.Context, req DownloadURLRequest) (*DownloadURLResponse, error) {
	return s.downloadURLWithDialer(ctx, req, nil, nil)
}

func (s *Service) downloadURLWithDialer(
	ctx context.Context,
	req DownloadURLRequest,
	lookup func(context.Context, string) ([]netip.Addr, error),
	rawDial func(context.Context, string, string) (net.Conn, error),
) (*DownloadURLResponse, error) {
	dest, err := absPath(req.DestinationPath)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(dest); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(dest); err == nil && !req.Overwrite {
		return nil, status.Errorf(codes.AlreadyExists, "%s already exists", dest)
	}

	maxBytes := req.MaxBytes
	if maxBytes == 0 {
		maxBytes = DefaultDownloadMaxBytes
	}
	maxRedirects := req.MaxRedirects
	if maxRedirects == 0 {
		maxRedirects = DefaultDownloadMaxRedirect
	}
	if maxRedirects > MaxDownloadRedirectsCap {
		maxRedirects = MaxDownloadRedirectsCap
	}

	ctx, cancel := context.WithTimeout(ctx, boundedTimeout(req.TimeoutSeconds, DefaultFileOpTimeout))
	defer cancel()

	// Pre-validate initial URL before creating HTTP request.
	if _, _, err := ValidateDownloadURL(ctx, req.URL, lookup); err != nil {
		return nil, err
	}

	if rawDial == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		rawDial = d.DialContext
	}
	if lookup == nil {
		lookup = func(c context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(c, "ip", h)
		}
	}

	transport := &http.Transport{
		Proxy: nil, // Never bypass SSRF policy via ambient proxy env vars.
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "invalid dial target %q", addr)
			}
			var ips []netip.Addr
			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				if verr := ValidateSSRFIP(ip); verr != nil {
					return nil, verr
				}
				ips = []netip.Addr{ip.Unmap()}
			} else {
				resolved, rerr := lookup(dctx, host)
				if rerr != nil || len(resolved) == 0 {
					return nil, status.Errorf(codes.FailedPrecondition, "resolve %q: %v", host, rerr)
				}
				for _, r := range resolved {
					if verr := ValidateSSRFIP(r); verr != nil {
						return nil, verr
					}
					ips = append(ips, r.Unmap())
				}
			}
			var lastErr error
			for _, ip := range ips {
				conn, derr := rawDial(dctx, network, net.JoinHostPort(ip.String(), port))
				if derr == nil {
					return conn, nil
				}
				lastErr = derr
			}
			return nil, lastErr
		},
		ResponseHeaderTimeout: 30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if uint32(len(via)) > maxRedirects {
				return status.Errorf(codes.FailedPrecondition, "too many redirects (max %d)", maxRedirects)
			}
			if _, _, err := ValidateDownloadURL(r.Context(), r.URL.String(), lookup); err != nil {
				return err
			}
			return nil
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, req.URL, nil)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid URL: %v", err)
	}
	httpReq.Header.Set("User-Agent", "OpsHub-Agent/1.0")

	resp, err := client.Do(httpReq)
	if err != nil {
		if _, ok := status.FromError(err); ok {
			return nil, err
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if _, ok := status.FromError(urlErr.Err); ok {
				return nil, urlErr.Err
			}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, status.Error(codes.DeadlineExceeded, "download timed out")
		}
		return nil, status.Errorf(codes.FailedPrecondition, "download failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, status.Errorf(codes.FailedPrecondition, "remote server returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > 0 && uint64(resp.ContentLength) > maxBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "remote file size (%d bytes) exceeds max_bytes (%d)", resp.ContentLength, maxBytes)
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return nil, toStatus(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".opshub-download-*")
	if err != nil {
		return nil, toStatus(err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	hasher := sha256.New()
	limit := int64(maxBytes)
	if maxBytes >= uint64(1<<62) {
		limit = 1 << 62
	}
	n, cerr := copyWithContext(ctx, io.MultiWriter(tmp, hasher), io.LimitReader(resp.Body, limit+1))
	if cerr != nil {
		if errors.Is(cerr, context.DeadlineExceeded) {
			return nil, status.Error(codes.DeadlineExceeded, "download timed out")
		}
		return nil, toStatus(cerr)
	}
	if uint64(n) > maxBytes {
		return nil, status.Errorf(codes.ResourceExhausted, "download exceeded max_bytes (%d)", maxBytes)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))
	if exp := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256)); exp != "" && digest != exp {
		return nil, status.Errorf(codes.FailedPrecondition, "sha256 mismatch: got %s, want %s", digest, exp)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return nil, toStatus(err)
	}
	if err := tmp.Close(); err != nil {
		return nil, toStatus(err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return nil, toStatus(err)
	}
	committed = true

	return &DownloadURLResponse{
		DestinationPath: dest,
		BytesWritten:    uint64(n),
		SHA256:          digest,
		FinalURL:        resp.Request.URL.String(),
	}, nil
}

// ---- 6. Safe Recycle Bin (TrashFiles, RestoreTrash, DeleteTrash) ----

var validTrashIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{4,64}$`)

func computePathSize(p string) int64 {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0
	}
	if !fi.IsDir() {
		return fi.Size()
	}
	var total int64
	_ = filepath.WalkDir(p, func(_ string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

func (s *Service) TrashFiles(ctx context.Context, req TrashFilesRequest) (*TrashFilesResponse, error) {
	if len(req.Items) == 0 {
		return nil, status.Error(codes.InvalidArgument, "items required")
	}
	trashBase := s.trashBaseDir()
	if err := os.MkdirAll(trashBase, 0o700); err != nil {
		return nil, toStatus(err)
	}
	realTrashBase, err := resolveRealPath(trashBase)
	if err != nil {
		return nil, toStatus(err)
	}

	// Pre-validate all paths before moving anything.
	type validatedItem struct {
		id       string
		origPath string
		isDir    bool
		size     int64
	}
	validated := make([]validatedItem, 0, len(req.Items))
	for _, it := range req.Items {
		if !validTrashIDRe.MatchString(it.ID) {
			return nil, status.Errorf(codes.InvalidArgument, "invalid trash id %q", it.ID)
		}
		p, err := absPath(it.Path)
		if err != nil {
			return nil, err
		}
		if err := checkProtectedPath(p); err != nil {
			return nil, err
		}
		realP, rerr := resolveRealPath(p)
		if rerr == nil && (isWithinRoot(realP, realTrashBase) || isWithinRoot(realTrashBase, realP)) {
			return nil, status.Errorf(codes.PermissionDenied, "cannot trash recycle bin path %s", p)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, toStatus(err)
		}
		validated = append(validated, validatedItem{
			id:       it.ID,
			origPath: p,
			isDir:    fi.IsDir(),
			size:     computePathSize(p),
		})
	}

	results := make([]TrashItemResult, 0, len(validated))
	for _, it := range validated {
		dst := filepath.Join(trashBase, it.id)
		if err := os.Rename(it.origPath, dst); err != nil {
			if isCrossDeviceErr(err) {
				if cerr := copyRecursive(ctx, it.origPath, dst, true); cerr != nil {
					return nil, toStatus(cerr)
				}
				if rerr := os.RemoveAll(it.origPath); rerr != nil {
					return nil, toStatus(rerr)
				}
			} else {
				return nil, toStatus(err)
			}
		}
		results = append(results, TrashItemResult{
			ID:           it.id,
			OriginalPath: it.origPath,
			TrashPath:    dst,
			IsDir:        it.isDir,
			SizeBytes:    it.size,
		})
	}
	return &TrashFilesResponse{Items: results}, nil
}

func (s *Service) validatePathInsideTrash(p string) (string, error) {
	clean, err := absPath(p)
	if err != nil {
		return "", err
	}
	trashBase := s.trashBaseDir()
	realTrashBase, err := resolveRealPath(trashBase)
	if err != nil {
		return "", toStatus(err)
	}
	realP, err := resolveRealPath(clean)
	if err != nil {
		return "", toStatus(err)
	}
	if realP == realTrashBase || !isWithinRoot(realP, realTrashBase) {
		return "", status.Errorf(codes.PermissionDenied, "path %s is outside recycle bin", clean)
	}
	return clean, nil
}

func (s *Service) RestoreTrash(ctx context.Context, req RestoreTrashRequest) (*RestoreTrashResponse, error) {
	trashPath, err := s.validatePathInsideTrash(req.TrashPath)
	if err != nil {
		return nil, err
	}
	origPath, err := absPath(req.OriginalPath)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedPath(origPath); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(trashPath); err != nil {
		return nil, toStatus(err)
	}
	if _, err := os.Lstat(origPath); err == nil {
		if !req.Overwrite {
			return nil, status.Errorf(codes.AlreadyExists, "restore destination %s already exists", origPath)
		}
		if err := os.RemoveAll(origPath); err != nil {
			return nil, toStatus(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(origPath), 0o755); err != nil {
		return nil, toStatus(err)
	}
	if err := os.Rename(trashPath, origPath); err != nil {
		if isCrossDeviceErr(err) {
			if cerr := copyRecursive(ctx, trashPath, origPath, true); cerr != nil {
				return nil, toStatus(cerr)
			}
			if rerr := os.RemoveAll(trashPath); rerr != nil {
				return nil, toStatus(rerr)
			}
		} else {
			return nil, toStatus(err)
		}
	}
	return &RestoreTrashResponse{RestoredPath: origPath}, nil
}

func (s *Service) DeleteTrash(_ context.Context, req DeleteTrashRequest) (*DeleteTrashResponse, error) {
	var (
		removed uint32
		freed   uint64
	)
	for _, raw := range req.TrashPaths {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		tp, err := s.validatePathInsideTrash(raw)
		if err != nil {
			return nil, err
		}
		if _, err := os.Lstat(tp); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		sz := computePathSize(tp)
		if err := os.RemoveAll(tp); err != nil {
			return nil, toStatus(err)
		}
		removed++
		if sz > 0 {
			freed += uint64(sz)
		}
	}
	return &DeleteTrashResponse{
		RemovedCount: removed,
		FreedBytes:   freed,
	}, nil
}

// FormatBuiltinErr provides a clean error string helper for logs.
func FormatBuiltinErr(op string, err error) string {
	return fmt.Sprintf("fileop %s: %v", op, err)
}
