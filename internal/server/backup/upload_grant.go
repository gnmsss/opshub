package backup

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"

	automationdomain "opshub/internal/modules/automation/domain"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

// S3UploadGrantProvider implements automationdomain.UploadGrantProvider using
// minio-go/v7 presigned PUT/GET URLs so host agents stream backup artifacts
// directly to/from S3-compatible object storage over HTTP/TLS.
type S3UploadGrantProvider struct {
	store *store.Store
	box   *secret.Box
	now   func() time.Time
}

// NewS3UploadGrantProvider constructs an S3UploadGrantProvider.
func NewS3UploadGrantProvider(st *store.Store, box *secret.Box) *S3UploadGrantProvider {
	return &S3UploadGrantProvider{
		store: st,
		box:   box,
		now:   time.Now,
	}
}

func cleanGrantObjectKey(raw string) (string, error) {
	k := strings.TrimSpace(raw)
	if k == "" || strings.HasPrefix(k, "/") || strings.Contains(k, "..") || strings.ContainsAny(k, "\r\n\x00") {
		return "", fmt.Errorf("%w: invalid object_key", automationdomain.ErrInvalidGrantRequest)
	}
	cleaned := path.Clean(k)
	if cleaned == "." || cleaned == "/" || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: invalid object_key", automationdomain.ErrInvalidGrantRequest)
	}
	return cleaned, nil
}

func (p *S3UploadGrantProvider) loadS3Target(ctx context.Context, storageID int64) (*s3Target, error) {
	if storageID <= 0 {
		return nil, fmt.Errorf("%w: storage_id must be > 0", automationdomain.ErrInvalidGrantRequest)
	}
	st, err := p.store.GetStorage(ctx, storageID)
	if err != nil {
		return nil, err
	}
	if st.Type != "s3" {
		return nil, fmt.Errorf("%w: storage type %q is not s3", automationdomain.ErrUploadGrantUnsupported, st.Type)
	}
	sk, err := p.box.Decrypt(st.Config.SecretKey)
	if err != nil {
		return nil, err
	}
	return newS3(st.Config, sk)
}

// IssueUploadGrant issues a short-lived presigned PUT URL (or multipart PUT part URLs).
func (p *S3UploadGrantProvider) IssueUploadGrant(ctx context.Context, req automationdomain.UploadGrantRequest) (*automationdomain.UploadGrant, error) {
	if req.MaxBytes < 0 {
		return nil, fmt.Errorf("%w: max_bytes cannot be negative", automationdomain.ErrInvalidGrantRequest)
	}
	relKey, err := cleanGrantObjectKey(req.ObjectKey)
	if err != nil {
		return nil, err
	}
	s3t, err := p.loadS3Target(ctx, req.StorageID)
	if err != nil {
		return nil, err
	}

	ttl := automationdomain.ClampGrantTTL(req.TTL)
	fullKey := s3t.key(relKey)
	expiresAt := p.now().UTC().Add(ttl)

	headers := map[string]string{}
	if ct := strings.TrimSpace(req.ContentType); ct != "" {
		headers["Content-Type"] = ct
	} else {
		headers["Content-Type"] = "application/octet-stream"
	}

	if req.MultipartParts > 1 {
		if req.MultipartParts > 10000 {
			return nil, fmt.Errorf("%w: multipart_parts exceeds 10000", automationdomain.ErrInvalidGrantRequest)
		}
		core := minio.Core{Client: s3t.client}
		uploadID, err := core.NewMultipartUpload(ctx, s3t.bucket, fullKey, minio.PutObjectOptions{
			ContentType: headers["Content-Type"],
		})
		if err != nil {
			return nil, fmt.Errorf("initiate multipart upload: %w", err)
		}
		partURLs := make([]string, 0, req.MultipartParts)
		for partNum := 1; partNum <= req.MultipartParts; partNum++ {
			q := url.Values{}
			q.Set("partNumber", strconv.Itoa(partNum))
			q.Set("uploadId", uploadID)
			u, err := s3t.client.Presign(ctx, http.MethodPut, s3t.bucket, fullKey, ttl, q)
			if err != nil {
				return nil, fmt.Errorf("presign multipart part %d: %w", partNum, err)
			}
			partURLs = append(partURLs, u.String())
		}
		return &automationdomain.UploadGrant{
			Method:            http.MethodPut,
			URL:               partURLs[0],
			Headers:           headers,
			ObjectKey:         fullKey,
			ExpiresAt:         expiresAt,
			MaxBytes:          req.MaxBytes,
			MultipartPartURLs: partURLs,
			MultipartPartSize: req.PartSize,
			UploadID:          uploadID,
		}, nil
	}

	u, err := s3t.client.PresignedPutObject(ctx, s3t.bucket, fullKey, ttl)
	if err != nil {
		return nil, fmt.Errorf("presign put object: %w", err)
	}
	return &automationdomain.UploadGrant{
		Method:    http.MethodPut,
		URL:       u.String(),
		Headers:   headers,
		ObjectKey: fullKey,
		ExpiresAt: expiresAt,
		MaxBytes:  req.MaxBytes,
	}, nil
}

// IssueDownloadGrant issues a short-lived presigned GET URL with optional expected SHA-256 metadata.
func (p *S3UploadGrantProvider) IssueDownloadGrant(ctx context.Context, req automationdomain.DownloadGrantRequest) (*automationdomain.DownloadGrant, error) {
	if req.MaxBytes < 0 {
		return nil, fmt.Errorf("%w: max_bytes cannot be negative", automationdomain.ErrInvalidGrantRequest)
	}
	if req.ExpectedSHA256 != "" && !IsValidSHA256(req.ExpectedSHA256) {
		return nil, fmt.Errorf("%w: expected_sha256 must be 64 lowercase hex characters", automationdomain.ErrInvalidGrantRequest)
	}
	relKey, err := cleanGrantObjectKey(req.ObjectKey)
	if err != nil {
		return nil, err
	}
	s3t, err := p.loadS3Target(ctx, req.StorageID)
	if err != nil {
		return nil, err
	}

	ttl := automationdomain.ClampGrantTTL(req.TTL)
	fullKey := relKey
	if s3t.prefix != "" && !strings.HasPrefix(relKey, s3t.prefix+"/") {
		fullKey = s3t.key(relKey)
	}
	u, err := s3t.client.PresignedGetObject(ctx, s3t.bucket, fullKey, ttl, nil)
	if err != nil {
		return nil, fmt.Errorf("presign get object: %w", err)
	}
	return &automationdomain.DownloadGrant{
		Method:         http.MethodGet,
		URL:            u.String(),
		ObjectKey:      fullKey,
		ExpectedSHA256: req.ExpectedSHA256,
		ExpiresAt:      p.now().UTC().Add(ttl),
		MaxBytes:       req.MaxBytes,
	}, nil
}
