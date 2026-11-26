package domain

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrUploadGrantUnsupported is returned when a storage backend does not support presigned grants.
	ErrUploadGrantUnsupported = errors.New("automation: storage does not support presigned upload grants")
	// ErrInvalidGrantRequest is returned when an upload or download grant request fails validation.
	ErrInvalidGrantRequest = errors.New("automation: invalid upload/download grant request")
)

const (
	DefaultGrantTTL = 15 * time.Minute
	MinGrantTTL     = 1 * time.Minute
	MaxGrantTTL     = 60 * time.Minute
)

// UploadGrantRequest specifies parameters for issuing a short-lived presigned upload grant.
type UploadGrantRequest struct {
	StorageID      int64
	ObjectKey      string
	ContentType    string
	MaxBytes       int64
	TTL            time.Duration
	MultipartParts int   // 0 or 1 = single PUT; >1 = multipart upload
	PartSize       int64 // bytes per part when MultipartParts > 1
}

// UploadGrant holds short-lived presigned upload URL(s) and constraints for direct agent transfer.
type UploadGrant struct {
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers,omitempty"`
	ObjectKey         string            `json:"object_key"`
	ExpiresAt         time.Time         `json:"expires_at"`
	MaxBytes          int64             `json:"max_bytes"`
	CACertPEM         []byte            `json:"ca_cert_pem,omitempty"`
	MultipartPartURLs []string          `json:"multipart_part_urls,omitempty"`
	MultipartPartSize int64             `json:"multipart_part_size,omitempty"`
	UploadID          string            `json:"upload_id,omitempty"`
}

// DownloadGrantRequest specifies parameters for issuing a short-lived presigned download grant.
type DownloadGrantRequest struct {
	StorageID      int64
	ObjectKey      string
	ExpectedSHA256 string
	MaxBytes       int64
	TTL            time.Duration
}

// DownloadGrant holds a short-lived presigned GET URL and verification metadata for direct agent transfer.
type DownloadGrant struct {
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	ObjectKey      string            `json:"object_key"`
	ExpectedSHA256 string            `json:"expected_sha256,omitempty"`
	ExpiresAt      time.Time         `json:"expires_at"`
	MaxBytes       int64             `json:"max_bytes"`
	CACertPEM      []byte            `json:"ca_cert_pem,omitempty"`
}

// UploadGrantProvider issues short-lived presigned S3/MinIO PUT and GET grants
// so managed host agents can transfer backup artifacts directly over HTTP/TLS
// without proxying payloads through the control plane or invoking curl.
type UploadGrantProvider interface {
	IssueUploadGrant(ctx context.Context, req UploadGrantRequest) (*UploadGrant, error)
	IssueDownloadGrant(ctx context.Context, req DownloadGrantRequest) (*DownloadGrant, error)
}

// ClampGrantTTL normalizes a requested grant TTL into [MinGrantTTL, MaxGrantTTL].
func ClampGrantTTL(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		return DefaultGrantTTL
	}
	if ttl < MinGrantTTL {
		return MinGrantTTL
	}
	if ttl > MaxGrantTTL {
		return MaxGrantTTL
	}
	return ttl
}
