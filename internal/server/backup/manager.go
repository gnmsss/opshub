package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "opshub/gen/opshub/agent/v1"
	alertingdomain "opshub/internal/modules/alerting/domain"
	"opshub/internal/platform/eventbus"
	"opshub/internal/platform/extension"
	"opshub/internal/server/database"
	"opshub/internal/server/hub"
	"opshub/internal/server/remote"
	"opshub/internal/server/secret"
	"opshub/internal/server/store"
)

type Manager struct {
	store *store.Store
	hub   *hub.Hub
	box   *secret.Box
	log   *slog.Logger
	bus   *eventbus.Bus

	mu          sync.Mutex
	running     map[int64]bool // job IDs currently running
	dialer      extension.AgentControlDialer
	loopDrainer extension.LoopDrainer
}

func NewManager(st *store.Store, h *hub.Hub, box *secret.Box, log *slog.Logger) *Manager {
	return &Manager{store: st, hub: h, box: box, log: log, running: map[int64]bool{}}
}

// SetAgentDialer routes all backup/restore agent control dials through
// AgentRouter (enabling transparent HA peer forwarding when decorated by EE HA).
func (m *Manager) SetAgentDialer(d extension.AgentControlDialer) {
	m.mu.Lock()
	m.dialer = d
	m.mu.Unlock()
}

func (m *Manager) dialControl(ctx context.Context, serverID string) (agentv1.AgentControlServiceClient, error) {
	m.mu.Lock()
	d := m.dialer
	m.mu.Unlock()
	if d != nil {
		return d.DialControl(ctx, serverID)
	}
	if m.hub == nil {
		return nil, errors.New("agent hub unavailable")
	}
	return m.hub.Control(serverID)
}

func (m *Manager) controlFunc(ctx context.Context) func(string) (agentv1.AgentControlServiceClient, error) {
	return func(serverID string) (agentv1.AgentControlServiceClient, error) {
		return m.dialControl(ctx, serverID)
	}
}

// SetEventBus attaches the shared domain event bus so backup failures publish
// backup.failed events to the Alerting engine.
func (m *Manager) SetEventBus(bus *eventbus.Bus) {
	m.mu.Lock()
	m.bus = bus
	m.mu.Unlock()
}

func randSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Target builds the storage backend for a storage record.
func (m *Manager) Target(st *store.Storage) (Target, error) {
	switch st.Type {
	case "server":
		if !strings.HasPrefix(st.Config.Dir, "/") {
			return nil, errors.New("本地存储目录必须是绝对路径")
		}
		return serverTarget{dir: path.Clean(st.Config.Dir)}, nil
	case "s3":
		sk, err := m.box.Decrypt(st.Config.SecretKey)
		if err != nil {
			return nil, err
		}
		return newS3(st.Config, sk)
	}
	return nil, fmt.Errorf("未知存储类型 %q", st.Type)
}

// TestStorage verifies an S3 storage (server storage needs no test).
func (m *Manager) TestStorage(ctx context.Context, st *store.Storage) error {
	t, err := m.Target(st)
	if err != nil {
		return err
	}
	if s3, ok := t.(*s3Target); ok {
		return s3.Test(ctx)
	}
	return nil
}

// DBClient returns a client for a managed database instance.
func (m *Manager) DBClient(ctx context.Context, id int64) (database.Client, error) {
	inst, err := m.store.GetDBInstance(ctx, id)
	if err != nil {
		return database.Client{}, errors.New("数据库实例不存在")
	}
	pw, err := m.box.Decrypt(inst.Password)
	if err != nil {
		return database.Client{}, err
	}
	ctrl, err := m.dialControl(ctx, inst.ServerID)
	if err != nil {
		return database.Client{}, err
	}
	return database.Client{Inst: inst, Password: pw, Ctrl: ctrl}, nil
}

// Spec describes one backup to perform.
type Spec struct {
	JobID     *int64
	ServerID  string
	Kind      string // mysql | postgres | redis | dir
	Source    store.BackupSource
	StorageID int64
}

var safeLabel = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// Label is a human-readable description of a backup source.
func (m *Manager) Label(ctx context.Context, kind string, src store.BackupSource) string {
	if kind == "dir" {
		return src.Path
	}
	name := fmt.Sprintf("实例 #%d", src.InstanceID)
	if inst, err := m.store.GetDBInstance(ctx, src.InstanceID); err == nil {
		name = inst.Name
	}
	if kind == "redis" {
		return name
	}
	if src.Database == "" {
		return name + "（全部）"
	}
	return name + " / " + src.Database
}

// Validate checks a spec before running or saving it as a job.
func (m *Manager) Validate(ctx context.Context, s *Spec) error {
	_, _, err := m.validateSpec(ctx, s)
	return err
}

func (m *Manager) validateSpec(ctx context.Context, s *Spec) (*store.Storage, *store.DBInstance, error) {
	if s.Kind == "mysql" {
		inst, dest, err := m.store.ReadMySQLBackupConfiguration(ctx, s.ServerID, s.Source.InstanceID, s.StorageID)
		if errors.Is(err, store.ErrMySQLBackupStorage) {
			return nil, nil, errors.New("存储不存在或不可用")
		}
		if err != nil {
			return nil, nil, errors.New("数据库实例不存在或与备份类型或服务器不匹配")
		}
		if s.Source.Database != "" {
			if err := database.ValidName(s.Source.Database); err != nil {
				return nil, nil, err
			}
		}
		return dest, inst, nil
	}
	st, err := m.store.GetStorage(ctx, s.StorageID)
	if err != nil {
		return nil, nil, errors.New("存储不存在")
	}
	switch s.Kind {
	case "dir":
		p := path.Clean(s.Source.Path)
		if !strings.HasPrefix(p, "/") || p == "/" {
			return nil, nil, errors.New("目录必须是绝对路径，且不能是 /")
		}
		s.Source = store.BackupSource{Path: p}
	case "postgres", "redis", "mongodb":
		inst, err := m.store.GetDBInstance(ctx, s.Source.InstanceID)
		if err != nil {
			return nil, nil, errors.New("数据库实例不存在")
		}
		if inst.Type != s.Kind || inst.ServerID != s.ServerID {
			return nil, nil, errors.New("数据库实例与备份类型或服务器不匹配")
		}
		if s.Kind == "redis" {
			s.Source.Database = ""
		} else if s.Source.Database != "" {
			if err := database.ValidName(s.Source.Database); err != nil {
				return nil, nil, err
			}
		}
		return st, inst, nil
	default:
		return nil, nil, fmt.Errorf("未知备份类型 %q", s.Kind)
	}
	return st, nil, nil
}

// dumpCommand returns the shell command producing the raw (uncompressed)
// backup on stdout, its env, file extension, and the extra exit code that
// still counts as success.
func (m *Manager) dumpCommand(ctx context.Context, plan backupPlan) (string, []string, string, string, error) {
	s := plan.spec
	if s.Kind == "dir" {
		return `tar -cf - -C "$OPSHUB_PARENT" "$OPSHUB_BASE"`,
			[]string{"OPSHUB_PARENT=" + path.Dir(s.Source.Path), "OPSHUB_BASE=" + path.Base(s.Source.Path)},
			"tar.gz", "1", nil // tar exits 1 when files changed while reading
	}
	var c database.Client
	var err error
	if freezesBackupPlan(s.Kind) {
		c, err = m.plannedDatabaseClient(plan)
	} else {
		c, err = m.DBClient(ctx, s.Source.InstanceID)
	}
	if err != nil {
		return "", nil, "", "", err
	}
	env := append(c.ShellEnv(), "OPSHUB_DB="+s.Source.Database)
	switch s.Kind {
	case "mysql":
		target := `--databases "$OPSHUB_DB"`
		if s.Source.Database == "" {
			target = "--all-databases"
		}
		return c.ShellPrefix("mysqldump") + ` --single-transaction --routines --triggers --events ` + target, env, "sql.gz", "0", nil
	case "postgres":
		if s.Source.Database == "" {
			return c.ShellPrefix("pg_dumpall") + ` --clean --if-exists`, env, "sql.gz", "0", nil
		}
		return c.ShellPrefix("pg_dump") + ` --clean --if-exists "$OPSHUB_DB"`, env, "sql.gz", "0", nil
	case "redis":
		// Ask Redis for a consistent RDB snapshot, then stream it out.
		if c.Inst.Mode == "container" {
			return `(` + c.ShellPrefix("redis-cli") + ` --rdb /tmp/opshub-dump.rdb >/dev/null && docker exec "$OPSHUB_CONTAINER" cat /tmp/opshub-dump.rdb; rc=$?; docker exec "$OPSHUB_CONTAINER" rm -f /tmp/opshub-dump.rdb; exit $rc)`,
				env, "rdb.gz", "0", nil
		}
		return `(f=$(mktemp); ` + c.ShellPrefix("redis-cli") + ` --rdb "$f" >/dev/null && cat "$f"; rc=$?; rm -f "$f"; exit $rc)`, env, "rdb.gz", "0", nil
	case "mongodb":
		return mongoDumpCommand(c), env, "archive.gz", "0", nil
	}
	return "", nil, "", "", errors.New("unknown kind")
}

// dumpScript wraps a dump command: gzip it into $OPSHUB_OUT, preserve the
// dump's own exit code (POSIX sh has no pipefail), print the file size.
const dumpScript = `umask 077
{ %s 2>"$OPSHUB_OUT.err"; echo $? > "$OPSHUB_OUT.rc"; } | gzip -c > "$OPSHUB_OUT"
gz=$?
rc=$(cat "$OPSHUB_OUT.rc" 2>/dev/null || echo 1)
err=$(tail -c 2000 "$OPSHUB_OUT.err" 2>/dev/null)
rm -f "$OPSHUB_OUT.rc" "$OPSHUB_OUT.err"
if [ "$rc" != 0 ] && [ "$rc" != "$OPSHUB_OKRC" ]; then echo "$err" >&2; rm -f "$OPSHUB_OUT"; exit 1; fi
if [ "$gz" != 0 ]; then echo "gzip failed" >&2; rm -f "$OPSHUB_OUT"; exit 1; fi
wc -c < "$OPSHUB_OUT"
`

// The durable ID distinguishes records in this controller; entropy also
// separates new attempts across independently initialized/cloned ledgers.
func backupArtifactIdentity(id int64) (string, error) {
	if id < 1 {
		return "", errors.New("未能确认备份记录编号")
	}
	var entropy [16]byte
	if _, err := io.ReadFull(rand.Reader, entropy[:]); err != nil {
		return "", errors.New("未能创建备份文件标识")
	}
	return fmt.Sprintf("r%d_%x", id, entropy), nil
}

func backupArtifactFilename(label, kind, extension, identity string, now time.Time) string {
	name := safeLabel.ReplaceAllString(strings.ReplaceAll(label, " / ", "_"), "_")
	name = strings.Trim(name, "_")
	if name == "" {
		name = kind
	}
	// The normalized label is ASCII. Leave sufficient room for the identity,
	// timestamp and existing compressed extension in a filesystem basename.
	if len(name) > 96 {
		name = name[:96]
	}
	return fmt.Sprintf("%s_%s_%s.%s", name, now.Format("20060102_150405"), identity, extension)
}

func backupDumpSize(raw []byte) (int64, error) {
	size, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || size <= 0 {
		return 0, errors.New("未能确认备份文件大小")
	}
	return size, nil
}

// Start creates a record and runs the backup in the background. done (may
// be nil) is called when the backup finishes.
func (m *Manager) Start(ctx context.Context, s Spec, done func()) (*store.BackupRecord, error) {
	plan, err := m.prepareBackupPlan(ctx, s)
	if err != nil {
		return nil, err
	}
	// Keep the returned record's job pointer independent of the worker plan.
	jobID := s.JobID
	s = plan.spec
	if _, err := m.dialControl(ctx, s.ServerID); err != nil {
		return nil, err
	}
	rec := &store.BackupRecord{JobID: jobID, ServerID: s.ServerID, Kind: s.Kind, Source: s.Source,
		Label: m.Label(ctx, s.Kind, s.Source), StorageID: s.StorageID, Status: "running", StartedAt: time.Now().Unix()}
	if err := m.store.SaveRecord(ctx, rec); err != nil {
		return nil, err
	}
	if rec.ID < 1 {
		return nil, errors.New("未能确认备份记录编号")
	}
	// Keep the caller's running snapshot separate from fields the worker
	// prepares before publishing the completed database record.
	working := *rec
	go func() {
		if done != nil {
			defer done()
		}
		bctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		m.run(bctx, plan, &working)
	}()
	return rec, nil
}

func (m *Manager) run(ctx context.Context, plan backupPlan, rec *store.BackupRecord) {
	m.finishBackup(ctx, plan, rec, m.execute(ctx, plan, rec))
}

func (m *Manager) finishBackup(ctx context.Context, plan backupPlan, rec *store.BackupRecord, err error) {
	rec.FinishedAt = time.Now().Unix()
	if err != nil {
		rec.Status, rec.Error = "failed", err.Error()
		rec.ArtifactSHA256, rec.StorageRevision = "", 0
		rec.SHA256, rec.VerifyOutcome = "", ""
		m.log.Error("backup failed", "record", rec.ID, "label", rec.Label, "err", err)
	} else {
		rec.Status = "success"
	}
	if err := m.store.SaveRecord(context.Background(), rec); err != nil {
		m.log.Error("save backup record", "err", err)
		return
	}
	if rec.Status == "success" {
		m.log.Info("backup done", "record", rec.ID, "label", rec.Label, "size", rec.Size, "location", rec.Location)
	} else {
		m.mu.Lock()
		bus := m.bus
		m.mu.Unlock()
		if bus != nil {
			var srvName, groupID string
			if srv, serr := m.store.GetServer(context.Background(), rec.ServerID); serr == nil && srv != nil {
				srvName = srv.Name
				groupID = srv.GroupID
			}
			var jobIDStr string
			if rec.JobID != nil {
				jobIDStr = strconv.FormatInt(*rec.JobID, 10)
			}
			bus.Publish(context.Background(), alertingdomain.BackupFailedEvent{
				OrgID:      alertingdomain.DefaultOrgID,
				ServerID:   rec.ServerID,
				ServerName: srvName,
				GroupID:    groupID,
				JobID:      jobIDStr,
				Label:      rec.Label,
				Error:      rec.Error,
				At:         time.Now().UTC(),
			})
		}
	}
	// Rejecting changed database configuration must not trigger a subsequent
	// retention mutation against a changed destination. An unconfirmed
	// MySQL-family dump or local publication does not retire backups.
	sourceChanged, destChanged := backupPlanErrors(plan.spec.Kind)
	if plan.spec.JobID != nil && !errors.Is(err, sourceChanged) && !errors.Is(err, destChanged) &&
		!errors.Is(err, errMySQLDumpUnconfirmed) && !errors.Is(err, errMySQLPublishUnconfirmed) {
		if plan.spec.Kind == "mysql" {
			// The command can outlive configuration selection. Keep old
			// artifacts if the captured scope is no longer current.
			if _, drift := m.plannedBackupStorage(ctx, plan); drift != nil {
				return
			}
		}
		m.applyRetention(context.Background(), *plan.spec.JobID)
	}
}

func (m *Manager) execute(ctx context.Context, plan backupPlan, rec *store.BackupRecord) error {
	return m.executeBackupWithControl(ctx, plan, rec, m.controlFunc(ctx))
}

func (m *Manager) executeBackupWithControl(ctx context.Context, plan backupPlan, rec *store.BackupRecord, control func(string) (agentv1.AgentControlServiceClient, error)) error {
	s := plan.spec
	rec.ArtifactSHA256, rec.StorageRevision = "", 0
	identity, err := backupArtifactIdentity(rec.ID)
	if err != nil {
		return err
	}
	var st *store.Storage
	if freezesBackupPlan(s.Kind) {
		st, err = m.plannedBackupStorage(ctx, plan)
		if err != nil {
			return err
		}
	}
	ctrl, err := control(s.ServerID)
	if err != nil {
		if s.Kind == "mysql" {
			if _, drift := m.plannedBackupStorage(ctx, plan); drift != nil {
				return drift
			}
		}
		return err
	}
	if !freezesBackupPlan(s.Kind) {
		st, err = m.plannedBackupStorage(ctx, plan)
		if err != nil {
			return err
		}
	}
	target, err := m.Target(st)
	if err != nil {
		if freezesBackupPlan(s.Kind) {
			_, changed := backupPlanErrors(s.Kind)
			return changed
		}
		return err
	}
	if s.Kind == "dir" {
		// tar reports a missing path with the same exit code (1) as the
		// tolerated "file changed while reading", so check up front.
		if ok, err := remote.Exists(ctx, ctrl, s.Source.Path); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("目录不存在：%s", s.Source.Path)
		}
	}
	cmd, env, ext, okrc, err := m.dumpCommand(ctx, plan)
	if err != nil {
		return err
	}
	file := backupArtifactFilename(rec.Label, s.Kind, ext, identity, time.Now())
	tmp := "/tmp/opshub-backup-" + identity + "." + ext
	if s.Kind == "mysql" {
		// A source/destination change during control acquisition or while
		// preparing the command must stop before any dump or file cleanup.
		// After this last local observation only frozen values are used.
		if _, err := m.plannedBackupStorage(ctx, plan); err != nil {
			return err
		}
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = remote.Remove(cleanup, ctrl, tmp)
	}()
	env = append(env, "OPSHUB_OUT="+tmp, "OPSHUB_OKRC="+okrc)

	script := fmt.Sprintf(dumpScript, cmd)
	var size int64
	if s.Kind == "mysql" {
		size, err = runMySQLDump(ctx, ctrl, script, env)
	} else {
		size, err = runLegacyDump(ctx, ctrl, script, env)
	}
	if err != nil {
		return err
	}

	server := s.ServerID
	if srv, err := m.store.GetServer(ctx, s.ServerID); err == nil {
		server = safeLabel.ReplaceAllString(srv.Name, "_") + "-" + srv.ID[:6]
	}
	key := path.Join(server, s.Kind, file)
	var loc, digest, universalSHA string
	var revision int64
	if s3t, ok := target.(*s3Target); ok {
		loc, universalSHA, err = s3t.storeWithSHA256(ctx, ctrl, tmp, key, size)
	} else {
		loc, digest, revision, err = storePublishedBackup(ctx, ctrl, target, st.Revision, s.Kind, tmp, key, size)
	}
	if err != nil {
		return err
	}
	if loc == "" {
		return errors.New("备份发布回执未确认")
	}
	if digest != "" {
		universalSHA = digest
	} else if universalSHA == "" {
		// Compute universal SHA-256 for mysql, postgres, redis, and oversize dir artifacts.
		if computed, shaErr := computeRemoteFileSHA256(ctx, ctrl, loc); shaErr == nil && computed != "" {
			universalSHA = computed
		} else if shaErr != nil && !errors.Is(shaErr, errReadFileUnimplemented) {
			return fmt.Errorf("计算备份 SHA-256 失败：%w", shaErr)
		}
	}
	rec.Location, rec.Size = loc, size
	rec.ArtifactSHA256, rec.StorageRevision = digest, revision
	rec.SHA256 = universalSHA
	if universalSHA != "" {
		rec.VerifyOutcome = "verified"
	}
	return nil
}

func runLegacyDump(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) (int64, error) {
	res, err := remote.Exec(ctx, ctrl, []string{"sh", "-c", script}, env, nil, 6*time.Hour)
	if err != nil {
		return 0, err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if msg == "" {
			msg = "备份命令失败"
		}
		return 0, errors.New(msg)
	}
	return backupDumpSize(res.Stdout)
}

func storePublishedBackup(ctx context.Context, ctrl agentv1.AgentControlServiceClient, target Target, storageRevision int64, kind, tmp, key string, size int64) (string, string, int64, error) {
	if t, ok := target.(serverTarget); ok && kind == "dir" && size > 0 && size <= maxArchiveEvidenceSize {
		if storageRevision <= 0 || storageRevision > store.MaxBackupStorageRevision {
			return "", "", 0, errors.New("备份存储版本未确认")
		}
		loc, digest, err := t.storeArchiveEvidence(ctx, ctrl, tmp, key, size)
		if err != nil {
			return "", "", 0, err
		}
		return loc, digest, storageRevision, nil
	}
	if t, ok := target.(serverTarget); ok && kind == "mysql" {
		loc, err := t.storeMySQL(ctx, ctrl, tmp, key, size)
		return loc, "", 0, err
	}
	loc, err := target.Store(ctx, ctrl, tmp, key, size)
	return loc, "", 0, err
}

// applyRetention keeps a job's newest Keep successful backups (deleting
// older files) and its 10 newest failed records.
func (m *Manager) applyRetention(ctx context.Context, jobID int64) {
	m.applyRetentionWithControl(ctx, jobID, m.controlFunc(ctx))
}

func (m *Manager) applyRetentionWithControl(ctx context.Context, jobID int64, control func(string) (agentv1.AgentControlServiceClient, error)) {
	job, err := m.store.GetJob(ctx, jobID)
	if err != nil || job.Keep <= 0 {
		return
	}
	recs, err := m.store.ListRecords(ctx, jobID, 10000)
	if err != nil {
		return
	}
	ok, failed := 0, 0
	for _, r := range recs {
		switch r.Status {
		case "success":
			ok++
			if ok > job.Keep {
				if err := m.deleteRecordWithControl(ctx, r, control); err != nil {
					m.log.Warn("retention delete failed", "record", r.ID, "err", err)
				}
			}
		case "failed":
			failed++
			if failed > 10 {
				_ = m.store.DeleteRecord(ctx, r.ID)
			}
		}
	}
}

// DeleteRecord removes a backup's file and its record. If the file can't
// be reached (server offline), the record is kept and an error returned.
func (m *Manager) DeleteRecord(ctx context.Context, r *store.BackupRecord) error {
	return m.deleteRecordWithControl(ctx, r, m.controlFunc(ctx))
}

var errDeleteBackupStorageChanged = errors.New("备份登记的原存储配置无法确认，未删除备份")

func (m *Manager) deleteRecordWithControl(ctx context.Context, r *store.BackupRecord, control func(string) (agentv1.AgentControlServiceClient, error)) error {
	if r.Status == "running" {
		return errors.New("备份正在进行中")
	}
	if r.Status == "success" && r.Location != "" {
		evidencedDir := r.Kind == "dir" && r.StorageRevision > 0 && r.ArtifactSHA256 != ""
		st, err := m.store.GetStorage(ctx, r.StorageID)
		if evidencedDir && (err != nil || !matchesDirectoryDeleteStorage(r, st)) {
			return errDeleteBackupStorageChanged
		}
		if err != nil {
			return err
		}
		t, err := m.Target(st)
		if err != nil {
			return err
		}
		var ctrl agentv1.AgentControlServiceClient
		if st.Type == "server" {
			if ctrl, err = control(r.ServerID); err != nil {
				return err
			}
		}
		if evidencedDir {
			// Do not use a newer Storage or another Agent. The local check
			// only catches changes visible here and is not atomic with
			// remote deletion or verification of the archived inode.
			current, err := m.store.GetStorage(ctx, r.StorageID)
			if err != nil || !matchesDirectoryDeleteStorage(r, current) || *current != *st {
				return errDeleteBackupStorageChanged
			}
		}
		if err := t.Delete(ctx, ctrl, r.Location); err != nil {
			return err
		}
	}
	return m.store.DeleteRecord(ctx, r.ID)
}

// The path is the original archive's recorded absolute server-local name.
// Match its original profile before dispatch; never recompute the path from
// the current profile or use this lexical check as remote link validation.
func matchesDirectoryDeleteStorage(r *store.BackupRecord, st *store.Storage) bool {
	if st == nil || st.ID != r.StorageID || st.Type != "server" || st.Revision != r.StorageRevision ||
		!path.IsAbs(st.Config.Dir) || !path.IsAbs(r.Location) || path.Clean(r.Location) != r.Location {
		return false
	}
	root := path.Clean(st.Config.Dir)
	return r.Location != root && strings.HasPrefix(r.Location, strings.TrimSuffix(root, "/")+"/")
}

// Open streams a stored backup for download.
func (m *Manager) Open(ctx context.Context, r *store.BackupRecord) (*Download, error) {
	if r.Status != "success" {
		return nil, errors.New("备份未成功，无法下载")
	}
	st, err := m.store.GetStorage(ctx, r.StorageID)
	if err != nil {
		return nil, err
	}
	t, err := m.Target(st)
	if err != nil {
		return nil, err
	}
	var ctrl agentv1.AgentControlServiceClient
	if st.Type == "server" {
		if ctrl, err = m.dialControl(ctx, r.ServerID); err != nil {
			return nil, err
		}
	}
	rc, size, err := t.Open(ctx, ctrl, r.Location)
	if err != nil {
		return nil, err
	}
	return &Download{ReadCloser: rc, Size: size, Name: path.Base(r.Location)}, nil
}

// Restore loads a backup back into its source (database or directory).
func (m *Manager) Restore(ctx context.Context, r *store.BackupRecord) error {
	if r.Status != "success" {
		return errors.New("只能恢复成功的备份")
	}
	if r.Kind == "mysql" {
		return m.restoreMySQL(ctx, *r, m.controlFunc(ctx), m.Target)
	}
	if r.Kind == "redis" {
		return m.restoreRedis(ctx, *r, m.controlFunc(ctx), m.Target)
	}
	ctrl, err := m.dialControl(ctx, r.ServerID)
	if err != nil {
		return err
	}
	st, err := m.store.GetStorage(ctx, r.StorageID)
	if err != nil {
		return err
	}
	t, err := m.Target(st)
	if err != nil {
		return err
	}
	var script string
	var env []string
	switch r.Kind {
	case "dir":
		script = `set -e
(set -o pipefail) 2>/dev/null && set -o pipefail
rcfile="${OPSHUB_FILE}.gzrc"
trap 'rm -f "$rcfile"' EXIT
gzip -t "$OPSHUB_FILE"
{ gunzip -c "$OPSHUB_FILE"; echo $? > "$rcfile"; } | tar -xf - -C "$OPSHUB_PARENT"
rc=$(cat "$rcfile" 2>/dev/null || echo 1)
[ "$rc" = "0" ] || exit "$rc"
`
		env = []string{"OPSHUB_PARENT=" + path.Dir(r.Source.Path)}
		if err := remote.MkdirAll(ctx, ctrl, path.Dir(r.Source.Path)); err != nil {
			return err
		}
	case "postgres":
		c, err := m.DBClient(ctx, r.Source.InstanceID)
		if err != nil {
			return err
		}
		if script, err = c.RestoreScript(); err != nil {
			return err
		}
		db := r.Source.Database
		if db == "" {
			db = "postgres" // pg_dumpall output connects to each database itself
		}
		env = append(c.ShellEnv(), "OPSHUB_DB="+db)
	case "mongodb":
		c, err := m.DBClient(ctx, r.Source.InstanceID)
		if err != nil {
			return err
		}
		script = mongoRestoreScript(c)
		env = append(c.ShellEnv(), "OPSHUB_DB="+r.Source.Database)
	default:
		return fmt.Errorf("未知备份类型 %q", r.Kind)
	}
	file, cleanup, err := t.Fetch(ctx, ctrl, r.Location)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := verifyRemoteFileSHA256(ctx, ctrl, file, r.EffectiveSHA256()); err != nil {
		return err
	}
	env = append(env, "OPSHUB_FILE="+file)
	return runScript(ctx, ctrl, script, env)
}

func runScript(ctx context.Context, ctrl agentv1.AgentControlServiceClient, script string, env []string) error {
	res, err := remote.Exec(ctx, ctrl, []string{"sh", "-c", script}, env, nil, 6*time.Hour)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		msg := strings.TrimSpace(string(res.Stderr))
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		if msg == "" {
			msg = fmt.Sprintf("命令退出码 %d", res.ExitCode)
		}
		return errors.New(msg)
	}
	return nil
}

// Import loads an uploaded SQL file (name ends in .sql or .sql.gz) into a
// database: the upload is streamed to a temp file on the server first.
func (m *Manager) Import(ctx context.Context, c database.Client, db, filename string, body io.Reader) error {
	if err := database.ValidName(db); err != nil {
		return err
	}
	script, err := c.RestoreScript()
	if err != nil {
		return err
	}
	ext := ".sql"
	if strings.HasSuffix(strings.ToLower(filename), ".gz") {
		ext = ".sql.gz"
	}
	tmp := "/tmp/opshub-import-" + randSuffix() + ext
	defer remote.Remove(context.Background(), c.Ctrl, tmp)
	if err := remote.CreateFile(ctx, c.Ctrl, tmp, body, 0o600); err != nil {
		return err
	}
	return runScript(ctx, c.Ctrl, script, append(c.ShellEnv(), "OPSHUB_DB="+db, "OPSHUB_FILE="+tmp))
}

// ---- scheduling ----

// TriggerBackupJob satisfies automation/domain.BackupTrigger so host cron jobs
// of type backup_trigger can start an existing BackupJob by ID.
func (m *Manager) TriggerBackupJob(ctx context.Context, backupJobID int64) (int64, error) {
	j, err := m.store.GetJob(ctx, backupJobID)
	if err != nil {
		return 0, fmt.Errorf("备份任务 #%d 不存在", backupJobID)
	}
	rec, err := m.RunJob(ctx, j)
	if err != nil {
		return 0, err
	}
	return rec.ID, nil
}

// RunJob starts a job now unless it is already running.
func (m *Manager) RunJob(ctx context.Context, j *store.BackupJob) (*store.BackupRecord, error) {
	m.mu.Lock()
	if m.running[j.ID] {
		m.mu.Unlock()
		return nil, errors.New("该任务正在执行")
	}
	m.running[j.ID] = true
	m.mu.Unlock()
	id := j.ID
	release := func() {
		m.mu.Lock()
		delete(m.running, id)
		m.mu.Unlock()
	}
	rec, err := m.Start(ctx, Spec{JobID: &id, ServerID: j.ServerID, Kind: j.Kind, Source: j.Source, StorageID: j.StorageID}, release)
	if err != nil {
		release()
		return nil, err
	}
	return rec, nil
}

// PauseAndDrain pauses scheduled backup ticks and waits for any in-flight tick to finish.
func (m *Manager) PauseAndDrain(ctx context.Context) error {
	if m == nil {
		return nil
	}
	return m.loopDrainer.PauseAndDrain(ctx)
}

// Resume resumes scheduled backup ticks after maintenance mode ends.
func (m *Manager) Resume() {
	if m == nil {
		return
	}
	m.loopDrainer.Resume()
}

// Loop runs due jobs every 30 seconds.
func (m *Manager) Loop(ctx context.Context) {
	_ = m.store.FailStaleRunning(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.loopDrainer.RunTick(func() {
				m.tick(ctx)
			})
		}
	}
}

func (m *Manager) tick(ctx context.Context) {
	jobs, err := m.store.ListJobs(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	for _, j := range jobs {
		if !j.Enabled || j.NextRunAt == 0 || j.NextRunAt > now.Unix() {
			continue
		}
		j.LastRunAt = now.Unix()
		j.NextRunAt = Next(j.Schedule, now).Unix()
		if err := m.store.SaveJob(ctx, j); err != nil {
			continue
		}
		if _, err := m.RunJob(ctx, j); err != nil {
			m.log.Warn("scheduled backup not started", "job", j.Name, "err", err)
		}
	}
}

// Download is an open backup stream.
type Download struct {
	io.ReadCloser
	Size int64
	Name string
}
