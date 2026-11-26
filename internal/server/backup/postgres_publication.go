package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/database"
	"opshub/internal/server/store"
)

const postgresPublicationMarker = "opshub_pg_backup_v1:"

var postgresPublicationAck = regexp.MustCompile(`^opshub_pg_backup_v1:([1-9][0-9]{0,9}):([0-9a-f]{64})\n$`)

var (
	errPostgresPublicationScope   = errors.New("此备份证据仅支持直连 TLS Agent 上的单库、本机 PostgreSQL 与私有本地目录")
	errPostgresPublicationUnknown = errors.New("PostgreSQL 备份发布未确认；可能已存在，不重试、不移动或清理目标文件")
)

// One fixed operation on a trusted Agent. Use its own already-existing private
// directory as the working directory; reject symlink resolution, and do not
// create paths or expose other files. Both scratch and final name are here, so
// publication does not require a cross-filesystem copy.
const publishPostgresArchive = `set -eu
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
cd -P -- "$OPSHUB_BACKUP_DIR"
[ "$(pwd -P)" = "$OPSHUB_BACKUP_DIR" ]
[ "$(stat -c '%a:%u' -- .)" = "700:$(id -u)" ]
scratch=$(mktemp -d -- .opshub-postgres-stage.XXXXXXXX)
trap 'rm -f -- "$scratch/archive" "$scratch/pg.rc" "$scratch/gzip.rc"; rmdir -- "$scratch"' 0
trap 'exit 1' HUP INT TERM
(
  set +e
  env -i PATH=/usr/bin:/bin LC_ALL=C PGPASSFILE=/dev/null /bin/sh -c '
    IFS= read -r PGPASSWORD || exit 1
    export PGPASSWORD
    exec pg_dump --no-password --format=plain --host=127.0.0.1 --port="$1" --username="$2" --dbname="$3"
  ' opshub-pg-dump "$OPSHUB_DBPORT" "$OPSHUB_DBUSER" "$OPSHUB_DB"
  printf '%s\n' "$?" > "$scratch/pg.rc"
) 2>/dev/null |
(
  set +e
  gzip -c
  printf '%s\n' "$?" > "$scratch/gzip.rc"
) 2>/dev/null |
head -c 1073741825 > "$scratch/archive"
[ "$(cat -- "$scratch/pg.rc")" = 0 ]
[ "$(cat -- "$scratch/gzip.rc")" = 0 ]
[ -f "$scratch/archive" ]
[ ! -L "$scratch/archive" ]
size=$(stat -c '%s' -- "$scratch/archive")
[ "$size" -gt 0 ]
[ "$size" -le 1073741824 ]
digest() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  before=$(stat -c '%s|%d|%i|%y|%z' -- "$1") || return 1
  [ "${before%%|*}" = "$size" ] || return 1
  sum=$(sha256sum < "$1") || return 1
  [ "$(stat -c '%s|%d|%i|%y|%z' -- "$1")" = "$before" ] || return 1
  printf '%s\n' "${sum%% *}"
}
sha=$(digest "$scratch/archive")
ln -T -- "$scratch/archive" "$OPSHUB_ARCHIVE"
[ "$(digest "$OPSHUB_ARCHIVE")" = "$sha" ]
printf '%s%s:%s\n' '` + postgresPublicationMarker + `' "$size" "$sha"
`

type postgresArchiveResult struct {
	size int64
	sha  string
}

// Each tuple is parsed only from the single requested Agent operation. Require
// an explicit successful exit plus clean gRPC completion; no follow-up read,
// reconnect, caller-provided assertion or repeated operation can fill a gap.
func runPostgresPublication(ctx context.Context, ctrl agentv1.AgentControlServiceClient, env []string, stdin []byte) (postgresArchiveResult, error) {
	stream, err := ctrl.Exec(ctx, &agentv1.ExecRequest{
		Argv: []string{"/bin/sh", "-c", publishPostgresArchive}, Env: env, Stdin: stdin, Dir: "/", TimeoutSeconds: 6 * 3600,
	})
	if err != nil {
		return postgresArchiveResult{}, errPostgresPublicationUnknown
	}
	var output []byte
	exited := false
	for {
		frame, err := stream.Recv()
		if errors.Is(err, io.EOF) && exited {
			break
		}
		if err != nil || exited || frame == nil {
			return postgresArchiveResult{}, errPostgresPublicationUnknown
		}
		switch payload := frame.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			if len(payload.Stdout) == 0 || len(output)+len(payload.Stdout) > len(postgresPublicationMarker)+10+1+64+1 {
				return postgresArchiveResult{}, errPostgresPublicationUnknown
			}
			output = append(output, payload.Stdout...)
		case *agentv1.ExecResponse_ExitCode:
			if payload.ExitCode != 0 {
				return postgresArchiveResult{}, errPostgresPublicationUnknown
			}
			exited = true
		default:
			// Unexpected stderr can include sensitive data. Do not retain
			// or expose it, and do not accept otherwise successful framing.
			return postgresArchiveResult{}, errPostgresPublicationUnknown
		}
	}
	match := postgresPublicationAck.FindStringSubmatch(string(output))
	if match == nil || strings.Trim(match[2], "0") == "" {
		return postgresArchiveResult{}, errPostgresPublicationUnknown
	}
	size, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil || size <= 0 || size > maxArchiveEvidenceSize {
		return postgresArchiveResult{}, errPostgresPublicationUnknown
	}
	return postgresArchiveResult{size, match[2]}, nil
}

type publicationControl func(string) (agentv1.AgentControlServiceClient, context.Context, error)

// publishPostgresWithEvidence is an internal synchronous capability. No
// route, config flag, scheduler, automatic retry or existing backup callsite
// invokes it. The production control is the current authenticated TLS tunnel.
func (m *Manager) publishPostgresWithEvidence(ctx context.Context, s Spec) (int64, error) {
	return m.publishPostgresOnControl(ctx, s, m.hub.VerifiedPublicationControl)
}

func (m *Manager) publishPostgresOnControl(ctx context.Context, s Spec, control publicationControl) (int64, error) {
	if s.Kind != "postgres" || s.JobID != nil || s.Source.Database == "" || s.Source.Path != "" {
		return 0, errPostgresPublicationScope
	}
	plan, err := m.prepareBackupPlan(ctx, s)
	if err != nil {
		return 0, err
	}
	frozen := plan.database
	inst := frozen.instance
	dest := frozen.storage
	if inst.Mode != "host" || inst.Host != "127.0.0.1" || database.ValidateInstance(&inst) != nil ||
		dest.Type != "server" || !path.IsAbs(dest.Config.Dir) || dest.Config.Dir != path.Clean(dest.Config.Dir) ||
		dest.Config.Dir == "/" || strings.ContainsAny(dest.Config.Dir, "\x00\r\n") {
		return 0, errPostgresPublicationScope
	}
	client, err := m.plannedDatabaseClient(plan)
	if err != nil {
		return 0, err
	}
	if len(client.Password) > 512 || strings.ContainsAny(client.Password, "\x00\r\n") {
		return 0, errPostgresPublicationScope
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return 0, errors.New("无法生成 PostgreSQL 备份编号")
	}
	basename := "opshub-postgres-" + hex.EncodeToString(random[:]) + ".sql.gz"
	r := store.BackupRecord{ServerID: s.ServerID, Kind: s.Kind, Source: s.Source, Label: inst.Name + " / " + s.Source.Database,
		StorageID: s.StorageID, Status: "running", StartedAt: time.Now().Unix()}
	id, err := m.store.BeginPostgresPublication(ctx, r, inst.PostgresBackupRevision, dest.Revision, basename)
	if err != nil {
		return 0, errors.New("PostgreSQL 备份证据计划未确认，未发送发布命令")
	}
	r.ID = id
	ctrl, life, err := control(s.ServerID)
	var result postgresArchiveResult
	var dispatchErr error
	if err != nil || life == nil || life.Err() != nil || ctx.Err() != nil {
		dispatchErr = errors.New("已认证的直连 TLS Agent 不可用，未发送发布命令")
	} else if _, err := m.plannedBackupStorage(ctx, plan); err != nil {
		dispatchErr = err
	} else {
		// Cancellation is bound directly to the selected connection and
		// tunnel generation. Replacements never inherit this operation.
		worker, cancel := context.WithTimeout(life, 6*time.Hour)
		stopCaller := context.AfterFunc(ctx, cancel)
		result, dispatchErr = runPostgresPublication(worker, ctrl, []string{
			"OPSHUB_DBUSER=" + inst.Username, "OPSHUB_DBPORT=" + strconv.Itoa(inst.Port), "OPSHUB_DB=" + s.Source.Database,
			"OPSHUB_BACKUP_DIR=" + dest.Config.Dir, "OPSHUB_ARCHIVE=" + basename,
		}, []byte(client.Password+"\n"))
		stopCaller()
		cancel()
	}
	finalize, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	r.FinishedAt = time.Now().Unix()
	err = dispatchErr
	if err != nil {
		r.Status, r.Error = "failed", err.Error()
		if finishErr := m.store.SaveRecord(finalize, &r); finishErr != nil {
			return id, fmt.Errorf("PostgreSQL 备份发布记录未确认（编号 %d）", id)
		}
		return id, err
	}
	r.Status, r.Location, r.Size = "success", path.Join(dest.Config.Dir, basename), result.size
	if err := m.store.ConfirmPostgresPublication(finalize, r, inst.PostgresBackupRevision, dest.Revision, result.sha); err != nil {
		// Both updates may be confirmed only by that transaction. Do not
		// overwrite a possibly committed state or touch the final file.
		return id, fmt.Errorf("PostgreSQL 备份完成事务未确认（编号 %d），不重试、不清理归档", id)
	}
	return id, nil
}
