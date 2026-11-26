package infra

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"opshub/internal/modules/automation/domain"
	platformdb "opshub/internal/platform/db"
)

// SQLCronRepository implements domain.CronRepository over portable SQLite/PostgreSQL SQL.
type SQLCronRepository struct {
	db *platformdb.DB
}

// NewSQLCronRepository returns a CronRepository backed by platformdb.DB.
func NewSQLCronRepository(db *platformdb.DB) *SQLCronRepository {
	return &SQLCronRepository{db: db}
}

const cronJobCols = `id, org_id, server_id, name, task_type, cron_expr, timezone, payload_json, enabled, timeout_seconds, last_run_at, last_status, next_run_at, created_at, updated_at`

func scanCronJob(row interface{ Scan(...any) error }) (*domain.CronJob, error) {
	j := &domain.CronJob{}
	var payload string
	var enabled int
	if err := row.Scan(
		&j.ID, &j.OrgID, &j.ServerID, &j.Name, &j.TaskType, &j.CronExpr,
		&j.Timezone, &payload, &enabled, &j.TimeoutSeconds,
		&j.LastRunAt, &j.LastStatus, &j.NextRunAt, &j.CreatedAt, &j.UpdatedAt,
	); err != nil {
		return nil, err
	}
	j.Enabled = enabled != 0
	if payload == "" {
		payload = "{}"
	}
	j.PayloadJSON = json.RawMessage(payload)
	if desc, err := domain.DescribeCronZH(j.CronExpr); err == nil {
		j.Description = desc
	}
	return j, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *SQLCronRepository) ListJobs(ctx context.Context, filter domain.CronJobFilter) ([]*domain.CronJob, error) {
	var where []string
	var args []any

	orgID := filter.OrgID
	if orgID == "" {
		orgID = "default"
	}
	where = append(where, "org_id = ?")
	args = append(args, orgID)

	if filter.ServerID != "" {
		where = append(where, "server_id = ?")
		args = append(args, filter.ServerID)
	}
	if filter.TaskType != "" {
		where = append(where, "task_type = ?")
		args = append(args, filter.TaskType)
	}
	if filter.Enabled != nil {
		where = append(where, "enabled = ?")
		args = append(args, boolToInt(*filter.Enabled))
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + strings.ToLower(q) + "%"
		where = append(where, "(LOWER(name) LIKE ? OR LOWER(cron_expr) LIKE ?)")
		args = append(args, like, like)
	}

	query := "SELECT " + cronJobCols + " FROM cron_jobs WHERE " + strings.Join(where, " AND ") + " ORDER BY created_at DESC, id DESC"
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []*domain.CronJob{}
	for rows.Next() {
		j, err := scanCronJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (r *SQLCronRepository) GetJob(ctx context.Context, orgID, id string) (*domain.CronJob, error) {
	if orgID == "" {
		orgID = "default"
	}
	row := r.db.QueryRowContext(ctx, "SELECT "+cronJobCols+" FROM cron_jobs WHERE org_id = ? AND id = ?", orgID, id)
	j, err := scanCronJob(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrCronNotFound
	}
	return j, err
}

func (r *SQLCronRepository) CreateJob(ctx context.Context, job *domain.CronJob) error {
	payload := string(job.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO cron_jobs (id, org_id, server_id, name, task_type, cron_expr, timezone, payload_json, enabled, timeout_seconds, last_run_at, last_status, next_run_at, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		job.ID, job.OrgID, job.ServerID, job.Name, job.TaskType, job.CronExpr,
		job.Timezone, payload, boolToInt(job.Enabled), job.TimeoutSeconds,
		job.LastRunAt, job.LastStatus, job.NextRunAt, job.CreatedAt, job.UpdatedAt,
	)
	return err
}

func (r *SQLCronRepository) UpdateJob(ctx context.Context, job *domain.CronJob) error {
	payload := string(job.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	res, err := r.db.ExecContext(ctx,
		`UPDATE cron_jobs
		 SET server_id = ?, name = ?, task_type = ?, cron_expr = ?, timezone = ?, payload_json = ?, enabled = ?, timeout_seconds = ?, next_run_at = ?, updated_at = ?
		 WHERE org_id = ? AND id = ?`,
		job.ServerID, job.Name, job.TaskType, job.CronExpr, job.Timezone, payload,
		boolToInt(job.Enabled), job.TimeoutSeconds, job.NextRunAt, job.UpdatedAt,
		job.OrgID, job.ID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrCronNotFound
	}
	return nil
}

func (r *SQLCronRepository) DeleteJob(ctx context.Context, orgID, id string) error {
	if orgID == "" {
		orgID = "default"
	}
	res, err := r.db.ExecContext(ctx, `DELETE FROM cron_jobs WHERE org_id = ? AND id = ?`, orgID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return domain.ErrCronNotFound
	}
	return nil
}

func (r *SQLCronRepository) ListDueJobs(ctx context.Context, nowUnix int64) ([]*domain.CronJob, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT "+cronJobCols+" FROM cron_jobs WHERE enabled = 1 AND next_run_at > 0 AND next_run_at <= ? ORDER BY next_run_at ASC",
		nowUnix,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []*domain.CronJob{}
	for rows.Next() {
		j, err := scanCronJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (r *SQLCronRepository) ListEnabledJobsMissingNextRun(ctx context.Context) ([]*domain.CronJob, error) {
	rows, err := r.db.QueryContext(ctx,
		"SELECT "+cronJobCols+" FROM cron_jobs WHERE enabled = 1 AND next_run_at <= 0 ORDER BY created_at ASC",
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []*domain.CronJob{}
	for rows.Next() {
		j, err := scanCronJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (r *SQLCronRepository) UpdateJobScheduleState(ctx context.Context, id string, nextRunAt, lastRunAt int64, lastStatus string, updatedAt int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE cron_jobs SET next_run_at = ?, last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?`,
		nextRunAt, lastRunAt, lastStatus, updatedAt, id,
	)
	return err
}

func (r *SQLCronRepository) UpdateJobLastRun(ctx context.Context, id string, lastRunAt int64, lastStatus string, updatedAt int64) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE cron_jobs SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?`,
		lastRunAt, lastStatus, updatedAt, id,
	)
	return err
}

func (r *SQLCronRepository) CreateExecution(ctx context.Context, exec *domain.CronExecution) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO cron_executions (id, org_id, job_id, server_id, "trigger", started_at, finished_at, duration_ms, exit_code, status, output_text)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		exec.ID, exec.OrgID, exec.JobID, exec.ServerID, exec.Trigger,
		exec.StartedAt, exec.FinishedAt, exec.DurationMs, exec.ExitCode, exec.Status, exec.OutputText,
	)
	return err
}

func (r *SQLCronRepository) CompleteExecution(ctx context.Context, exec *domain.CronExecution) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE cron_executions SET finished_at = ?, duration_ms = ?, exit_code = ?, status = ?, output_text = ? WHERE id = ?`,
		exec.FinishedAt, exec.DurationMs, exec.ExitCode, exec.Status, exec.OutputText, exec.ID,
	)
	return err
}

func (r *SQLCronRepository) ListExecutions(ctx context.Context, orgID, jobID string, limit, offset int) ([]*domain.CronExecution, int, error) {
	if orgID == "" {
		orgID = "default"
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM cron_executions WHERE org_id = ? AND job_id = ?`,
		orgID, jobID,
	).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT id, org_id, job_id, server_id, "trigger", started_at, finished_at, duration_ms, exit_code, status, output_text
		 FROM cron_executions
		 WHERE org_id = ? AND job_id = ?
		 ORDER BY started_at DESC, id DESC
		 LIMIT ? OFFSET ?`,
		orgID, jobID, limit, offset,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []*domain.CronExecution{}
	for rows.Next() {
		e := &domain.CronExecution{}
		if err := rows.Scan(
			&e.ID, &e.OrgID, &e.JobID, &e.ServerID, &e.Trigger,
			&e.StartedAt, &e.FinishedAt, &e.DurationMs, &e.ExitCode, &e.Status, &e.OutputText,
		); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (r *SQLCronRepository) FailStaleRunningExecutions(ctx context.Context, finishedAt int64, message string) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE cron_executions SET status = ?, finished_at = ?, exit_code = -1, output_text = ? WHERE status = ?`,
		domain.ExecStatusFailed, finishedAt, message, domain.ExecStatusRunning,
	)
	return err
}
