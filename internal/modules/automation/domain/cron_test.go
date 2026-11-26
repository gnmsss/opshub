package domain

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestParseCronValidExpressions(t *testing.T) {
	cases := []struct {
		expr string
		from time.Time
		want time.Time
	}{
		{
			expr: "* * * * *",
			from: time.Date(2026, 5, 10, 14, 30, 15, 0, time.UTC),
			want: time.Date(2026, 5, 10, 14, 31, 0, 0, time.UTC),
		},
		{
			expr: "*/5 * * * *",
			from: time.Date(2026, 5, 10, 14, 30, 0, 0, time.UTC),
			want: time.Date(2026, 5, 10, 14, 35, 0, 0, time.UTC),
		},
		{
			expr: "15 3 * * *",
			from: time.Date(2026, 5, 10, 3, 14, 59, 0, time.UTC),
			want: time.Date(2026, 5, 10, 3, 15, 0, 0, time.UTC),
		},
		{
			expr: "15 3 * * *",
			from: time.Date(2026, 5, 10, 3, 15, 0, 0, time.UTC),
			want: time.Date(2026, 5, 11, 3, 15, 0, 0, time.UTC),
		},
		{
			// Stepped range a-b/n
			expr: "10-20/5 9-17/4 * * 1-5",
			from: time.Date(2026, 5, 10, 12, 0, 0, 0, time.UTC), // Sunday
			want: time.Date(2026, 5, 11, 9, 10, 0, 0, time.UTC), // Monday
		},
		{
			// List with mixed ranges and single values + Sunday = 7
			expr: "0,30 8,20 * * 7",
			from: time.Date(2026, 5, 11, 10, 0, 0, 0, time.UTC), // Monday
			want: time.Date(2026, 5, 17, 8, 0, 0, 0, time.UTC),  // Next Sunday
		},
		{
			// Month and DOW aliases
			expr: "0 0 1 JAN,JUL *",
			from: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			want: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			// Vixie cron OR semantics when both DOM and DOW are restricted
			expr: "0 12 15 * MON",
			from: time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC), // Sunday May 10
			want: time.Date(2026, 5, 11, 12, 0, 0, 0, time.UTC), // Monday May 11 (matches DOW before 15th)
		},
		{
			// Leap day Feb 29
			expr: "0 0 29 2 *",
			from: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
			want: time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		},
	}

	for _, tc := range cases {
		sched, err := ParseCron(tc.expr)
		if err != nil {
			t.Fatalf("ParseCron(%q) unexpected error: %v", tc.expr, err)
		}
		got := sched.Next(tc.from)
		if !got.Equal(tc.want) {
			t.Errorf("ParseCron(%q).Next(%s) = %s, want %s", tc.expr, tc.from, got, tc.want)
		}
	}
}

func TestParseCronInvalidExpressions(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"* * * *",
		"* * * * * *",
		"60 * * * *",
		"-1 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"*/-2 * * * *",
		"10-5 * * * *",
		"1,,2 * * * *",
		"1/2/3 * * * *",
		"foo * * * *",
	}
	for _, expr := range invalid {
		if _, err := ParseCron(expr); !errors.Is(err, ErrInvalidCronExpr) {
			t.Errorf("ParseCron(%q) err = %v, want ErrInvalidCronExpr", expr, err)
		}
	}
}

func TestNextRunsAndImpossibleDate(t *testing.T) {
	from := time.Date(2026, 5, 10, 0, 0, 0, 0, time.UTC)
	runs, err := NextRuns("*/15 0 * * *", from, 5)
	if err != nil {
		t.Fatalf("NextRuns failed: %v", err)
	}
	if len(runs) != 5 {
		t.Fatalf("got %d runs, want 5", len(runs))
	}
	wantMinutes := []int{15, 30, 45, 0, 15}
	for i, r := range runs {
		if r.Minute() != wantMinutes[i] {
			t.Errorf("run[%d] minute = %d, want %d (full: %s)", i, r.Minute(), wantMinutes[i], r)
		}
		if i > 0 && !r.After(runs[i-1]) {
			t.Errorf("run[%d]=%s not strictly after run[%d]=%s", i, r, i-1, runs[i-1])
		}
	}

	// Feb 30 never exists
	if _, err := NextRuns("0 0 30 2 *", from, 3); !errors.Is(err, ErrInvalidCronExpr) {
		t.Fatalf("Feb 30 NextRuns err = %v, want ErrInvalidCronExpr", err)
	}
}

func TestDescribeCronZH(t *testing.T) {
	cases := []struct {
		expr     string
		contains string
	}{
		{"* * * * *", "每分钟"},
		{"*/5 * * * *", "每隔 5 分钟"},
		{"30 * * * *", "每小时第 30 分"},
		{"0 */2 * * *", "每隔 2 小时"},
		{"0 3 * * *", "每天 03:00"},
		{"15 4 * * 1", "每周一 04:15"},
		{"0 2 * * 1-5", "每周一至周五 02:00"},
		{"0 1 15 * *", "每月 15 日 01:00"},
	}
	for _, tc := range cases {
		desc, err := DescribeCronZH(tc.expr)
		if err != nil {
			t.Fatalf("DescribeCronZH(%q) error: %v", tc.expr, err)
		}
		if !strings.Contains(desc, tc.contains) {
			t.Errorf("DescribeCronZH(%q) = %q, expected substring %q", tc.expr, desc, tc.contains)
		}
	}
}

func TestValidateTaskPayload(t *testing.T) {
	// Valid shell
	if _, err := ValidateTaskPayload(TaskTypeShell, json.RawMessage(`{"script":"echo hi","work_dir":"/var/app"}`)); err != nil {
		t.Fatalf("valid shell rejected: %v", err)
	}
	// Empty shell script
	if _, err := ValidateTaskPayload(TaskTypeShell, json.RawMessage(`{"script":"   "}`)); !errors.Is(err, ErrCronInvalidInput) {
		t.Fatalf("empty shell script should fail, got %v", err)
	}
	// Valid URL
	out, err := ValidateTaskPayload(TaskTypeURL, json.RawMessage(`{"url":"https://example.com/health"}`))
	if err != nil {
		t.Fatalf("valid url rejected: %v", err)
	}
	if !strings.Contains(string(out), `"method":"GET"`) {
		t.Fatalf("expected default method GET in normalized payload: %s", string(out))
	}
	// Invalid URL scheme
	if _, err := ValidateTaskPayload(TaskTypeURL, json.RawMessage(`{"url":"file:///etc/passwd"}`)); !errors.Is(err, ErrCronInvalidInput) {
		t.Fatalf("file:// url should fail, got %v", err)
	}
	// Protected log_rotate path rejected
	if _, err := ValidateTaskPayload(TaskTypeLogRotate, json.RawMessage(`{"path":"/etc/passwd"}`)); !errors.Is(err, ErrCronInvalidInput) {
		t.Fatalf("protected log_rotate path should fail, got %v", err)
	}
	// Valid log_rotate
	if _, err := ValidateTaskPayload(TaskTypeLogRotate, json.RawMessage(`{"path":"/var/log/nginx/access.log","keep":14,"compress":true}`)); err != nil {
		t.Fatalf("valid log_rotate rejected: %v", err)
	}
	// Valid backup_trigger
	if _, err := ValidateTaskPayload(TaskTypeBackupTrigger, json.RawMessage(`{"backup_job_id":42}`)); err != nil {
		t.Fatalf("valid backup_trigger rejected: %v", err)
	}
	// Invalid backup_trigger
	if _, err := ValidateTaskPayload(TaskTypeBackupTrigger, json.RawMessage(`{"backup_job_id":0}`)); !errors.Is(err, ErrCronInvalidInput) {
		t.Fatalf("backup_job_id=0 should fail, got %v", err)
	}
}
