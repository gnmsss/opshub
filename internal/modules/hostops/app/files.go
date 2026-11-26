package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"opshub/internal/agent/control"
	"opshub/internal/modules/hostops/domain"
)

// CompressFiles compresses source paths into a .zip or .tar.gz archive on serverID.
func (s *Service) CompressFiles(ctx context.Context, _ domain.Actor, serverID string, req control.CompressRequest) (*control.CompressResponse, error) {
	if len(req.SourcePaths) == 0 {
		return nil, &domain.ValidationError{Message: "source_paths is required"}
	}
	if strings.TrimSpace(req.DestinationPath) == "" {
		return nil, &domain.ValidationError{Message: "destination_path is required"}
	}
	var resp control.CompressResponse
	if err := s.exec.FileOp(ctx, serverID, "compress", req, &resp, req.TimeoutSeconds); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ExtractArchive extracts a .zip or .tar.gz archive on serverID with strict Zip-Slip,
// symlink escape, max_entries, and zip-bomb protections enforced by the agent.
func (s *Service) ExtractArchive(ctx context.Context, _ domain.Actor, serverID string, req control.ExtractRequest) (*control.ExtractResponse, error) {
	if strings.TrimSpace(req.ArchivePath) == "" {
		return nil, &domain.ValidationError{Message: "archive_path is required"}
	}
	if strings.TrimSpace(req.DestinationDir) == "" {
		return nil, &domain.ValidationError{Message: "destination_dir is required"}
	}
	var resp control.ExtractResponse
	if err := s.exec.FileOp(ctx, serverID, "extract", req, &resp, req.TimeoutSeconds); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CopyFile copies a file or directory on serverID (rejects protected paths & symlink escapes).
func (s *Service) CopyFile(ctx context.Context, _ domain.Actor, serverID string, req control.CopyMoveRequest) (*control.CopyMoveResponse, error) {
	if strings.TrimSpace(req.From) == "" || strings.TrimSpace(req.To) == "" {
		return nil, &domain.ValidationError{Message: "from and to are required"}
	}
	var resp control.CopyMoveResponse
	if err := s.exec.FileOp(ctx, serverID, "copy", req, &resp, 120); err != nil {
		return nil, err
	}
	return &resp, nil
}

// MoveFile moves a file or directory on serverID (rejects protected paths & symlink escapes).
func (s *Service) MoveFile(ctx context.Context, _ domain.Actor, serverID string, req control.CopyMoveRequest) (*control.CopyMoveResponse, error) {
	if strings.TrimSpace(req.From) == "" || strings.TrimSpace(req.To) == "" {
		return nil, &domain.ValidationError{Message: "from and to are required"}
	}
	var resp control.CopyMoveResponse
	if err := s.exec.FileOp(ctx, serverID, "move", req, &resp, 120); err != nil {
		return nil, err
	}
	return &resp, nil
}

// SearchFiles searches filenames and/or file contents under root_dir on serverID.
func (s *Service) SearchFiles(ctx context.Context, serverID string, req control.SearchRequest) (*control.SearchResponse, error) {
	if strings.TrimSpace(req.RootDir) == "" {
		return nil, &domain.ValidationError{Message: "root_dir is required"}
	}
	if req.NamePattern == "" && req.ContentQuery == "" {
		return nil, &domain.ValidationError{Message: "name_pattern or content_query is required"}
	}
	var resp control.SearchResponse
	if err := s.exec.FileOp(ctx, serverID, "search", req, &resp, req.TimeoutSeconds); err != nil {
		return nil, err
	}
	return &resp, nil
}

// DownloadURL downloads a remote HTTP(S) URL onto serverID with strict SSRF protection
// enforced on both control-plane preflight and agent dial/redirect time.
func (s *Service) DownloadURL(ctx context.Context, _ domain.Actor, serverID string, req control.DownloadURLRequest) (*control.DownloadURLResponse, error) {
	if strings.TrimSpace(req.URL) == "" || strings.TrimSpace(req.DestinationPath) == "" {
		return nil, &domain.ValidationError{Message: "url and destination_path are required"}
	}
	// Defense-in-depth: pre-validate URL scheme & static/private literal IPs on control plane
	// before forwarding to the agent (which also enforces DNS + redirect + dial-time SSRF checks).
	if _, _, err := control.ValidateDownloadURL(ctx, req.URL, nil); err != nil {
		if strings.Contains(err.Error(), "SSRF blocked") {
			return nil, fmt.Errorf("%w: %s", domain.ErrForbidden, err.Error())
		}
		if strings.Contains(err.Error(), "unsupported URL scheme") || strings.Contains(err.Error(), "invalid download URL") || strings.Contains(err.Error(), "missing hostname") {
			return nil, &domain.ValidationError{Message: err.Error()}
		}
		// Allow agent to resolve hostnames that may only be resolvable from the target host,
		// while still rejecting private/metadata/loopback IPs directly on the agent!
	}

	var resp control.DownloadURLResponse
	if err := s.exec.FileOp(ctx, serverID, "download_url", req, &resp, req.TimeoutSeconds); err != nil {
		return nil, err
	}
	return &resp, nil
}

// TrashFiles moves files/directories into the host recycle bin and persists `file_trash_records`.
func (s *Service) TrashFiles(ctx context.Context, actor domain.Actor, serverID string, req domain.TrashRequest) ([]domain.FileTrashRecord, error) {
	if len(req.Paths) == 0 {
		return nil, &domain.ValidationError{Message: "paths is required"}
	}
	ttlDays := req.TTLDays
	if ttlDays <= 0 {
		ttlDays = s.trashTTLDays
	}
	if ttlDays > 365 {
		ttlDays = 365
	}

	specs := make([]control.TrashItemSpec, 0, len(req.Paths))
	for _, p := range req.Paths {
		if strings.TrimSpace(p) == "" {
			return nil, &domain.ValidationError{Message: "path cannot be empty"}
		}
		specs = append(specs, control.TrashItemSpec{
			ID:   randomID("tr_"),
			Path: p,
		})
	}

	var agentResp control.TrashFilesResponse
	if err := s.exec.FileOp(ctx, serverID, "trash", control.TrashFilesRequest{Items: specs}, &agentResp, 120); err != nil {
		return nil, err
	}

	now := s.nowFn()
	expiresAt := now.Add(time.Duration(ttlDays) * 24 * time.Hour).Unix()
	orgID := actor.OrgID
	if orgID == "" {
		orgID = "default"
	}

	records := make([]domain.FileTrashRecord, 0, len(agentResp.Items))
	for _, it := range agentResp.Items {
		rec := domain.FileTrashRecord{
			ID:           it.ID,
			OrgID:        orgID,
			ServerID:     serverID,
			OriginalPath: it.OriginalPath,
			TrashPath:    it.TrashPath,
			IsDir:        it.IsDir,
			SizeBytes:    it.SizeBytes,
			DeletedBy:    actor.Username,
			DeletedAt:    now.Unix(),
			ExpiresAt:    expiresAt,
		}
		if s.trash != nil {
			if err := s.trash.CreateTrashRecord(ctx, rec); err != nil {
				return nil, err
			}
		}
		records = append(records, rec)
	}
	return records, nil
}

// ListTrash lists active (unrestored) recycle-bin items for serverID.
func (s *Service) ListTrash(ctx context.Context, serverID string) (*domain.TrashListResult, error) {
	if s.trash == nil {
		return &domain.TrashListResult{Items: []domain.FileTrashRecord{}}, nil
	}
	items, err := s.trash.ListTrashRecords(ctx, serverID)
	if err != nil {
		return nil, err
	}
	var total int64
	for _, it := range items {
		total += it.SizeBytes
	}
	return &domain.TrashListResult{
		Items:      items,
		TotalBytes: total,
	}, nil
}

// RestoreTrash restores a recycle-bin item back to its original path and records `restored_at`.
func (s *Service) RestoreTrash(ctx context.Context, _ domain.Actor, serverID, trashID string, overwrite bool) (*domain.RestoreTrashResult, error) {
	if s.trash == nil {
		return nil, domain.ErrNotFound
	}
	rec, err := s.trash.GetTrashRecord(ctx, serverID, trashID)
	if err != nil {
		return nil, err
	}
	if rec.RestoredAt > 0 {
		return nil, &domain.ConflictError{Message: "trash item has already been restored"}
	}

	var resp control.RestoreTrashResponse
	if err := s.exec.FileOp(ctx, serverID, "restore_trash", control.RestoreTrashRequest{
		TrashPath:    rec.TrashPath,
		OriginalPath: rec.OriginalPath,
		Overwrite:    overwrite,
	}, &resp, 120); err != nil {
		return nil, err
	}

	restoredAt := s.nowFn().Unix()
	if err := s.trash.MarkTrashRestored(ctx, serverID, trashID, restoredAt); err != nil {
		return nil, err
	}
	return &domain.RestoreTrashResult{
		ID:           rec.ID,
		RestoredPath: resp.RestoredPath,
		RestoredAt:   restoredAt,
	}, nil
}

// DeleteTrashItem permanently deletes a single item from the recycle bin.
func (s *Service) DeleteTrashItem(ctx context.Context, _ domain.Actor, serverID, trashID string) (*domain.EmptyTrashResult, error) {
	if s.trash == nil {
		return nil, domain.ErrNotFound
	}
	rec, err := s.trash.GetTrashRecord(ctx, serverID, trashID)
	if err != nil {
		return nil, err
	}

	var resp control.DeleteTrashResponse
	if err := s.exec.FileOp(ctx, serverID, "delete_trash", control.DeleteTrashRequest{
		TrashPaths: []string{rec.TrashPath},
	}, &resp, 120); err != nil {
		return nil, err
	}
	if err := s.trash.DeleteTrashRecord(ctx, serverID, trashID); err != nil {
		return nil, err
	}
	return &domain.EmptyTrashResult{
		RemovedCount: resp.RemovedCount,
		FreedBytes:   resp.FreedBytes,
	}, nil
}

// EmptyTrash permanently deletes all (or only expired) recycle-bin items for serverID.
func (s *Service) EmptyTrash(ctx context.Context, _ domain.Actor, serverID string, expiredOnly bool) (*domain.EmptyTrashResult, error) {
	if s.trash == nil {
		return &domain.EmptyTrashResult{}, nil
	}
	var (
		items []domain.FileTrashRecord
		err   error
	)
	if expiredOnly {
		items, err = s.trash.ListExpiredTrashRecords(ctx, serverID, s.nowFn().Unix())
	} else {
		items, err = s.trash.ListTrashRecords(ctx, serverID)
	}
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return &domain.EmptyTrashResult{}, nil
	}

	paths := make([]string, 0, len(items))
	for _, it := range items {
		paths = append(paths, it.TrashPath)
	}
	var resp control.DeleteTrashResponse
	if err := s.exec.FileOp(ctx, serverID, "delete_trash", control.DeleteTrashRequest{
		TrashPaths: paths,
	}, &resp, 180); err != nil {
		return nil, err
	}
	for _, it := range items {
		_ = s.trash.DeleteTrashRecord(ctx, serverID, it.ID)
	}
	return &domain.EmptyTrashResult{
		RemovedCount: resp.RemovedCount,
		FreedBytes:   resp.FreedBytes,
	}, nil
}
