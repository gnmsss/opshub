// Package backup runs database and directory backups on managed servers,
// stores them on the server itself or in S3-compatible object storage,
// applies retention, restores, and schedules jobs.
package backup

import (
	"errors"
	"fmt"
	"strings"
	"time"

	automationdomain "opshub/internal/modules/automation/domain"
	"opshub/internal/server/store"
)

// ValidateSchedule checks a schedule's fields, supporting both legacy 3-preset
// schedules (hourly, daily, weekly) and arbitrary standard 5-field cron_expr.
func ValidateSchedule(s store.Schedule) error {
	expr := strings.TrimSpace(s.CronExpr)
	if s.Kind == "cron" || expr != "" {
		if expr == "" {
			return errors.New("Cron 表达式不能为空")
		}
		sched, err := automationdomain.ParseCron(expr)
		if err != nil {
			return fmt.Errorf("Cron 表达式无效：%v", err)
		}
		if sched.Next(time.Now()).IsZero() {
			return errors.New("Cron 表达式在有效日历范围内永不触发")
		}
		return nil
	}
	if s.Minute < 0 || s.Minute > 59 || s.Hour < 0 || s.Hour > 23 {
		return errors.New("时间无效")
	}
	switch s.Kind {
	case "hourly":
		if s.Every < 1 || s.Every > 24 {
			return errors.New("间隔需为 1-24 小时")
		}
	case "daily":
	case "weekly":
		if s.Weekday < 0 || s.Weekday > 6 {
			return errors.New("星期无效")
		}
	default:
		return errors.New("未知的计划类型")
	}
	return nil
}

// Next returns the first run time strictly after `after`.
func Next(s store.Schedule, after time.Time) time.Time {
	if expr := strings.TrimSpace(s.CronExpr); s.Kind == "cron" || expr != "" {
		if sched, err := automationdomain.ParseCron(expr); err == nil {
			if next := sched.Next(after); !next.IsZero() {
				return next
			}
		}
	}
	loc := after.Location()
	switch s.Kind {
	case "hourly":
		// Hours aligned to multiples of Every since midnight, at :Minute.
		t := time.Date(after.Year(), after.Month(), after.Day(), after.Hour(), s.Minute, 0, 0, loc)
		for i := 0; i < 48; i++ {
			if t.After(after) && t.Hour()%s.Every == 0 {
				return t
			}
			t = t.Add(time.Hour)
		}
		return after.Add(time.Duration(s.Every) * time.Hour)
	case "weekly":
		t := time.Date(after.Year(), after.Month(), after.Day(), s.Hour, s.Minute, 0, 0, loc)
		for i := 0; i < 8; i++ {
			if t.After(after) && int(t.Weekday()) == s.Weekday {
				return t
			}
			t = t.AddDate(0, 0, 1)
		}
	default: // daily
		t := time.Date(after.Year(), after.Month(), after.Day(), s.Hour, s.Minute, 0, 0, loc)
		if !t.After(after) {
			t = t.AddDate(0, 0, 1)
		}
		return t
	}
	return after.Add(24 * time.Hour)
}
