package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
)

// Target is where backup files end up.
type Target interface {
	// Store publishes a finished backup of the expected byte count. The
	// manager owns temporary cleanup; failed/unknown publication never
	// authorizes removing or reusing the final location.
	Store(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, error)
	// Open streams a stored backup (for download).
	Open(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) (io.ReadCloser, int64, error)
	// Fetch makes a stored backup available as a file on the server.
	Fetch(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) (string, func(), error)
	Delete(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) error
}

// ---- on the server itself ----

type serverTarget struct{ dir string }

// Use the Linux ln no-target-directory form: a directory or symlink to
// one is a collision, not somewhere to create a link inside. Do not retry
// after an ambiguous RPC. A direct link publishes the complete source on a
// shared filesystem; otherwise an owned sibling is copied and size-checked
// before the same final no-clobber operation. No path is interpreted as code.
const backupPublishedMarker = "opshub_backup_published"

const publishServerBackup = `set -eu
umask 077
[ -f "$OPSHUB_BACKUP_SRC" ] && [ ! -L "$OPSHUB_BACKUP_SRC" ] || exit 1
count=$(wc -c < "$OPSHUB_BACKUP_SRC")
[ "$count" -eq "$OPSHUB_BACKUP_SIZE" ]
if ln -T -- "$OPSHUB_BACKUP_SRC" "$OPSHUB_BACKUP_DST" 2>/dev/null; then
    printf '%s\n' '` + backupPublishedMarker + `'
    exit 0
fi
[ ! -e "$OPSHUB_BACKUP_DST" ] && [ ! -L "$OPSHUB_BACKUP_DST" ] || exit 1
stage=$(mktemp -- "$OPSHUB_BACKUP_DIR/.opshub-backup-stage.XXXXXXXX")
trap 'rm -f -- "$stage"' 0
trap 'exit 1' HUP INT TERM
cp -- "$OPSHUB_BACKUP_SRC" "$stage"
count=$(wc -c < "$stage")
[ "$count" -eq "$OPSHUB_BACKUP_SIZE" ]
ln -T -- "$stage" "$OPSHUB_BACKUP_DST"
printf '%s\n' '` + backupPublishedMarker + `'
`

const maxArchiveEvidenceSize int64 = 1 << 30

const archiveEvidenceMarker = "opshub_backup_sha256:"

// Keep the lighter legacy publication for ineligible artifacts. For a bounded
// directory archive, compare the completed source, any cross-filesystem copy,
// and the published file. No failure removes the final name: a copy may have
// been published even if the controller never receives its confirmation.
const publishServerBackupWithEvidence = `set -eu
umask 077
export LC_ALL=C
digest_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    before=$(stat -c '%s|%d|%i|%y|%z' -- "$1") || return 1
    [ "${before%%|*}" = "$OPSHUB_BACKUP_SIZE" ] || return 1
    output=$(sha256sum < "$1") || return 1
    after=$(stat -c '%s|%d|%i|%y|%z' -- "$1") || return 1
    [ "$after" = "$before" ] || return 1
    printf '%s\n' "${output%% *}"
}
source_digest=$(digest_file "$OPSHUB_BACKUP_SRC")
if ! ln -T -- "$OPSHUB_BACKUP_SRC" "$OPSHUB_BACKUP_DST" 2>/dev/null; then
    [ ! -e "$OPSHUB_BACKUP_DST" ] && [ ! -L "$OPSHUB_BACKUP_DST" ] || exit 1
    stage=$(mktemp -- "$OPSHUB_BACKUP_DIR/.opshub-backup-stage.XXXXXXXX")
    trap 'rm -f -- "$stage"' 0
    trap 'exit 1' HUP INT TERM
    cp -- "$OPSHUB_BACKUP_SRC" "$stage"
    stage_digest=$(digest_file "$stage")
    [ "$stage_digest" = "$source_digest" ]
    ln -T -- "$stage" "$OPSHUB_BACKUP_DST"
fi
source_after=$(digest_file "$OPSHUB_BACKUP_SRC")
[ "$source_after" = "$source_digest" ]
final_digest=$(digest_file "$OPSHUB_BACKUP_DST")
[ "$final_digest" = "$source_digest" ]
printf '%s%s\n' '` + archiveEvidenceMarker + `' "$final_digest"
`

func (t serverTarget) Store(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, error) {
	dst, receipt, err := t.publish(ctx, ctrl, tmpPath, key, expectedSize, publishServerBackup, runLegacyServerPublish)
	if err != nil {
		return "", err
	}
	if receipt != backupPublishedMarker+"\n" {
		return "", backupPublicationUnconfirmed()
	}
	return dst, nil
}

func (t serverTarget) storeArchiveEvidence(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, string, error) {
	if expectedSize <= 0 || expectedSize > maxArchiveEvidenceSize {
		return "", "", errors.New("备份归档大小超出校验范围")
	}
	dst, receipt, err := t.publish(ctx, ctrl, tmpPath, key, expectedSize, publishServerBackupWithEvidence, runLegacyServerPublish)
	if err != nil {
		return "", "", err
	}
	digest, ok := strings.CutPrefix(receipt, archiveEvidenceMarker)
	digest, end := strings.CutSuffix(digest, "\n")
	if !ok || !end || len(digest) != 64 || digest == strings.Repeat("0", 64) || strings.IndexFunc(digest, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) >= 0 {
		return "", "", backupPublicationUnconfirmed()
	}
	return dst, digest, nil
}

func backupPublicationUnconfirmed() error {
	return errors.New("备份发布未确认；目标可能已存在，请勿覆盖或重试同一路径")
}

var errMySQLPublishUnconfirmed = backupPublicationUnconfirmed()

// Use the existing local publication command and marker. For a MySQL
// dump only, the final marker cannot be accepted before clean gRPC EOF.
// No ambiguous outcome authorizes deleting/retrying the final pathname.
func (t serverTarget) storeMySQL(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, error) {
	loc, _, err := t.publish(ctx, ctrl, tmpPath, key, expectedSize, publishServerBackup, runMySQLServerPublish)
	return loc, err
}

func runMySQLServerPublish(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) (string, error) {
	receipt, ok := observeMySQLExec(ctx, ctrl, script, env, time.Hour)
	if !ok || receipt.exit != 0 || receipt.diagnostics || receipt.stdout != backupPublishedMarker+"\n" {
		return "", errMySQLPublishUnconfirmed
	}
	return receipt.stdout, nil
}

func runLegacyServerPublish(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) (string, error) {
	res, err := remote.Exec(ctx, ctrl, []string{"sh", "-c", script}, env, nil, time.Hour)
	if err != nil || res.ExitCode != 0 {
		return "", backupPublicationUnconfirmed()
	}
	return string(res.Stdout), nil
}

func (t serverTarget) publish(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64, script string,
	run func(context.Context, agentv1.AgentControlServiceClient, string, []string) (string, error)) (string, string, error) {
	if expectedSize <= 0 {
		return "", "", errors.New("未能确认备份文件大小")
	}
	dst := path.Join(t.dir, key)
	dir := path.Dir(dst)
	if err := remote.MkdirAll(ctx, ctrl, dir); err != nil {
		return "", "", err
	}
	publish, cancel := context.WithTimeout(ctx, time.Hour)
	defer cancel()
	receipt, err := run(publish, ctrl, script, []string{
		"OPSHUB_BACKUP_SRC=" + tmpPath,
		"OPSHUB_BACKUP_DST=" + dst,
		"OPSHUB_BACKUP_DIR=" + dir,
		"OPSHUB_BACKUP_SIZE=" + strconv.FormatInt(expectedSize, 10),
	})
	if err != nil {
		return "", "", err
	}
	return dst, receipt, nil
}

func (t serverTarget) Open(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) (io.ReadCloser, int64, error) {
	return remote.OpenFile(ctx, ctrl, location)
}

func (t serverTarget) Fetch(_ context.Context, _ agentv1.AgentControlServiceClient, location string) (string, func(), error) {
	return location, func() {}, nil
}

func (t serverTarget) Delete(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) error {
	return remote.Remove(ctx, ctrl, location)
}

// ---- S3-compatible (AWS S3, Aliyun OSS, Tencent COS, MinIO, ...) ----

type s3Target struct {
	client *minio.Client
	bucket string
	prefix string
}

func newS3(c store.StorageConfig, secretKey string) (*s3Target, error) {
	endpoint := strings.TrimSpace(c.Endpoint)
	secure := !c.Insecure
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		endpoint = u.Host
		secure = u.Scheme == "https"
	}
	if endpoint == "" || c.Bucket == "" || c.AccessKey == "" || secretKey == "" {
		return nil, errors.New("S3 配置不完整：需要 Endpoint、Bucket、AccessKey 和 SecretKey")
	}
	lookup := minio.BucketLookupAuto
	if c.PathStyle {
		lookup = minio.BucketLookupPath
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:        credentials.NewStaticV4(c.AccessKey, secretKey, ""),
		Secure:       secure,
		Region:       c.Region,
		BucketLookup: lookup,
	})
	if err != nil {
		return nil, err
	}
	return &s3Target{client: client, bucket: c.Bucket, prefix: strings.Trim(c.Prefix, "/")}, nil
}

func (t *s3Target) key(k string) string {
	if t.prefix == "" {
		return k
	}
	return t.prefix + "/" + k
}

// Test checks credentials and bucket access.
func (t *s3Target) Test(ctx context.Context) error {
	ok, err := t.client.BucketExists(ctx, t.bucket)
	if err != nil {
		return fmt.Errorf("连接失败：%v", err)
	}
	if !ok {
		return fmt.Errorf("存储桶 %s 不存在", t.bucket)
	}
	probe := t.key(".opshub-write-test")
	if _, err := t.client.PutObject(ctx, t.bucket, probe, strings.NewReader("ok"), 2, minio.PutObjectOptions{}); err != nil {
		return fmt.Errorf("没有写入权限：%v", err)
	}
	_ = t.client.RemoveObject(ctx, t.bucket, probe, minio.RemoveObjectOptions{})
	return nil
}

func (t *s3Target) Store(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, error) {
	loc, _, err := t.storeWithSHA256(ctx, ctrl, tmpPath, key, expectedSize)
	return loc, err
}

func (t *s3Target) storeWithSHA256(ctx context.Context, ctrl agentv1.AgentControlServiceClient, tmpPath, key string, expectedSize int64) (string, string, error) {
	if expectedSize <= 0 {
		return "", "", errors.New("未能确认备份文件大小")
	}
	r, size, err := remote.OpenFile(ctx, ctrl, tmpPath)
	if err != nil {
		return "", "", err
	}
	defer r.Close()
	if size != expectedSize {
		return "", "", errors.New("备份文件大小与完成回执不一致")
	}
	hasher := sha256.New()
	k := t.key(key)
	if _, err := t.client.PutObject(ctx, t.bucket, k, io.TeeReader(r, hasher), size, minio.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return "", "", fmt.Errorf("上传到对象存储失败：%v", err)
	}
	return k, hex.EncodeToString(hasher.Sum(nil)), nil
}

func (t *s3Target) Open(ctx context.Context, _ agentv1.AgentControlServiceClient, location string) (io.ReadCloser, int64, error) {
	obj, err := t.client.GetObject(ctx, t.bucket, location, minio.GetObjectOptions{})
	if err != nil {
		return nil, 0, err
	}
	st, err := obj.Stat()
	if err != nil {
		obj.Close()
		return nil, 0, err
	}
	return obj, st.Size, nil
}

func (t *s3Target) Fetch(ctx context.Context, ctrl agentv1.AgentControlServiceClient, location string) (string, func(), error) {
	obj, _, err := t.Open(ctx, ctrl, location)
	if err != nil {
		return "", nil, err
	}
	defer obj.Close()
	tmp := "/tmp/opshub-restore-" + randSuffix() + "-" + path.Base(location)
	if err := remote.CreateFile(ctx, ctrl, tmp, obj, 0o600); err != nil {
		return "", nil, err
	}
	return tmp, func() { _ = remote.Remove(context.Background(), ctrl, tmp) }, nil
}

func (t *s3Target) Delete(ctx context.Context, _ agentv1.AgentControlServiceClient, location string) error {
	return t.client.RemoveObject(ctx, t.bucket, location, minio.RemoveObjectOptions{})
}
