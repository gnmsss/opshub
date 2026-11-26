package backup

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/remote"
)

// ErrBackupDigestMismatch is returned when a backup artifact's SHA-256 fails verification
// prior to restore (fail-closed).
var ErrBackupDigestMismatch = errors.New("备份文件 SHA-256 校验失败，已中止恢复")

var errReadFileUnimplemented = errors.New("agent ReadFile RPC unimplemented")

// IsValidSHA256 reports whether s is a 64-character lowercase hex SHA-256 digest.
func IsValidSHA256(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func computeRemoteFileSHA256(ctx context.Context, ctrl agentv1.AgentControlServiceClient, remotePath string) (string, error) {
	r, _, err := remote.OpenFile(ctx, ctrl, remotePath)
	if err != nil {
		if status.Code(err) == codes.Unimplemented {
			return "", errReadFileUnimplemented
		}
		return "", err
	}
	defer r.Close()
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		if status.Code(err) == codes.Unimplemented {
			return "", errReadFileUnimplemented
		}
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifyRemoteFileSHA256 verifies a fetched backup file against expectedSHA256.
// If expectedSHA256 is empty (legacy pre-Wave-2C record), verification is skipped.
// If expectedSHA256 is non-empty, ANY read failure, malformed digest, or hash mismatch
// fails closed with ErrBackupDigestMismatch.
func verifyRemoteFileSHA256(ctx context.Context, ctrl agentv1.AgentControlServiceClient, remotePath, expectedSHA256 string) error {
	expected := strings.TrimSpace(expectedSHA256)
	if expected == "" {
		return nil
	}
	if !IsValidSHA256(expected) {
		return fmt.Errorf("%w: 记录中的校验和格式无效", ErrBackupDigestMismatch)
	}
	actual, err := computeRemoteFileSHA256(ctx, ctrl, remotePath)
	if err != nil {
		return fmt.Errorf("%w: 无法读取待恢复归档计算校验和 (%v)", ErrBackupDigestMismatch, err)
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("%w: 期望 %s，实际 %s", ErrBackupDigestMismatch, expected, actual)
	}
	return nil
}
