package backup

import (
	"testing"
	"time"

	"opshub/internal/server/store"
)

func TestNext(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	at := func(s string) time.Time {
		t, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
		if err != nil {
			panic(err)
		}
		return t
	}
	cases := []struct {
		s     store.Schedule
		after string
		want  string
	}{
		{store.Schedule{Kind: "daily", Hour: 3}, "2026-11-05 02:00", "2026-11-05 03:00"},
		{store.Schedule{Kind: "daily", Hour: 3}, "2026-11-05 03:00", "2026-11-06 03:00"}, // strictly after
		{store.Schedule{Kind: "daily", Hour: 3, Minute: 30}, "2026-12-31 23:59", "2027-01-01 03:30"},
		{store.Schedule{Kind: "hourly", Every: 6, Minute: 15}, "2026-11-05 02:00", "2026-11-05 06:15"},
		{store.Schedule{Kind: "hourly", Every: 6, Minute: 15}, "2026-11-05 18:15", "2026-11-06 00:15"},
		{store.Schedule{Kind: "hourly", Every: 1, Minute: 0}, "2026-11-05 02:00", "2026-11-05 03:00"},
		// 2026-11-05 is a Thursday (4). Next Sunday (0) 04:00 is 11-08.
		{store.Schedule{Kind: "weekly", Weekday: 0, Hour: 4}, "2026-11-05 10:00", "2026-11-08 04:00"},
		{store.Schedule{Kind: "weekly", Weekday: 4, Hour: 4}, "2026-11-05 10:00", "2026-11-12 04:00"},
		{store.Schedule{Kind: "weekly", Weekday: 4, Hour: 11}, "2026-11-05 10:00", "2026-11-05 11:00"},
	}
	for _, c := range cases {
		if got := Next(c.s, at(c.after)); !got.Equal(at(c.want)) {
			t.Errorf("Next(%+v, %s) = %s, want %s", c.s, c.after, got.Format("2006-01-02 15:04"), c.want)
		}
	}
}

func TestValidateSchedule(t *testing.T) {
	bad := []store.Schedule{
		{Kind: "hourly", Every: 0},
		{Kind: "hourly", Every: 25},
		{Kind: "daily", Hour: 24},
		{Kind: "daily", Minute: 60},
		{Kind: "weekly", Weekday: 7},
		{Kind: "monthly"},
	}
	for _, s := range bad {
		if ValidateSchedule(s) == nil {
			t.Errorf("%+v should be invalid", s)
		}
	}
	if ValidateSchedule(store.Schedule{Kind: "weekly", Weekday: 6, Hour: 23, Minute: 59}) != nil {
		t.Error("valid weekly rejected")
	}
}
