package domain

// FileTrashRecord is the persistent metadata record in `file_trash_records`.
type FileTrashRecord struct {
	ID           string `json:"id"`
	OrgID        string `json:"org_id"`
	ServerID     string `json:"server_id"`
	OriginalPath string `json:"original_path"`
	TrashPath    string `json:"trash_path"`
	IsDir        bool   `json:"is_dir"`
	SizeBytes    int64  `json:"size_bytes"`
	DeletedBy    string `json:"deleted_by"`
	DeletedAt    int64  `json:"deleted_at"`
	ExpiresAt    int64  `json:"expires_at"`
	RestoredAt   int64  `json:"restored_at,omitempty"`
}

// TrashListResult is returned by GET /api/servers/{id}/files/trash.
type TrashListResult struct {
	Items      []FileTrashRecord `json:"items"`
	TotalBytes int64             `json:"total_bytes"`
}

// TrashRequest is the input for POST /api/servers/{id}/files/trash.
type TrashRequest struct {
	Paths   []string `json:"paths"`
	TTLDays int      `json:"ttl_days,omitempty"` // default 30
}

// RestoreTrashResult is returned by POST /api/servers/{id}/files/trash/{tid}/restore.
type RestoreTrashResult struct {
	ID           string `json:"id"`
	RestoredPath string `json:"restored_path"`
	RestoredAt   int64  `json:"restored_at"`
}

// EmptyTrashResult is returned by POST /api/servers/{id}/files/trash/empty.
type EmptyTrashResult struct {
	RemovedCount uint32 `json:"removed_count"`
	FreedBytes   uint64 `json:"freed_bytes"`
}
