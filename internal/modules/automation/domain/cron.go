package domain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrInvalidCronExpr is returned when a 5-field cron expression is malformed.
	ErrInvalidCronExpr = errors.New("automation: invalid 5-field cron expression")
)

type cronField struct {
	bits     uint64
	wildcard bool
	raw      string
}

func (f cronField) match(v int) bool {
	if v < 0 || v >= 64 {
		return false
	}
	return (f.bits & (1 << uint(v))) != 0
}

// CronSchedule represents a parsed standard 5-field cron expression:
// minute (0-59) hour (0-23) dom (1-31) month (1-12) dow (0-7, 0 and 7 = Sunday).
type CronSchedule struct {
	Raw    string
	minute cronField
	hour   cronField
	dom    cronField
	month  cronField
	dow    cronField
}

var monthAliases = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowAliases = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}

// ParseCron parses a standard 5-field cron expression supporting *, */n,
// single values, ranges a-b, stepped ranges a-b/n, a/n, and comma lists.
func ParseCron(expr string) (*CronSchedule, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty expression", ErrInvalidCronExpr)
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return nil, fmt.Errorf("%w: expected 5 fields (minute hour dom month dow), got %d", ErrInvalidCronExpr, len(fields))
	}

	minF, err := parseCronField(fields[0], 0, 59, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: minute: %v", ErrInvalidCronExpr, err)
	}
	hourF, err := parseCronField(fields[1], 0, 23, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: hour: %v", ErrInvalidCronExpr, err)
	}
	domF, err := parseCronField(fields[2], 1, 31, nil, false)
	if err != nil {
		return nil, fmt.Errorf("%w: day-of-month: %v", ErrInvalidCronExpr, err)
	}
	monthF, err := parseCronField(fields[3], 1, 12, monthAliases, false)
	if err != nil {
		return nil, fmt.Errorf("%w: month: %v", ErrInvalidCronExpr, err)
	}
	dowF, err := parseCronField(fields[4], 0, 7, dowAliases, true)
	if err != nil {
		return nil, fmt.Errorf("%w: day-of-week: %v", ErrInvalidCronExpr, err)
	}

	return &CronSchedule{
		Raw:    strings.Join(fields, " "),
		minute: minF,
		hour:   hourF,
		dom:    domF,
		month:  monthF,
		dow:    dowF,
	}, nil
}

func parseCronField(raw string, minVal, maxVal int, aliases map[string]int, foldSevenToZero bool) (cronField, error) {
	if raw == "" {
		return cronField{}, errors.New("empty field")
	}
	out := cronField{
		raw:      raw,
		wildcard: raw == "*",
	}
	parts := strings.Split(raw, ",")
	for _, part := range parts {
		if part == "" {
			return cronField{}, errors.New("empty list item")
		}
		var step int
		base := part
		if strings.Contains(part, "/") {
			pieces := strings.Split(part, "/")
			if len(pieces) != 2 || pieces[0] == "" || pieces[1] == "" {
				return cronField{}, fmt.Errorf("invalid step %q", part)
			}
			n, err := strconv.Atoi(pieces[1])
			if err != nil || n <= 0 {
				return cronField{}, fmt.Errorf("invalid step value %q", pieces[1])
			}
			step = n
			base = pieces[0]
		} else {
			step = 1
		}

		var start, end int
		switch {
		case base == "*":
			start = minVal
			end = maxVal
			if foldSevenToZero {
				end = 6 // 0..6 covers all 7 weekdays without double-counting Sunday
			}
		case strings.Contains(base, "-"):
			bounds := strings.Split(base, "-")
			if len(bounds) != 2 || bounds[0] == "" || bounds[1] == "" {
				return cronField{}, fmt.Errorf("invalid range %q", base)
			}
			var err error
			start, err = parseCronAtom(bounds[0], minVal, maxVal, aliases)
			if err != nil {
				return cronField{}, err
			}
			end, err = parseCronAtom(bounds[1], minVal, maxVal, aliases)
			if err != nil {
				return cronField{}, err
			}
			if start > end {
				return cronField{}, fmt.Errorf("range start %d exceeds end %d", start, end)
			}
		default:
			v, err := parseCronAtom(base, minVal, maxVal, aliases)
			if err != nil {
				return cronField{}, err
			}
			start = v
			if strings.Contains(part, "/") {
				end = maxVal
				if foldSevenToZero && end == 7 {
					end = 6
				}
			} else {
				end = v
			}
		}

		for v := start; v <= end; v += step {
			bit := v
			if foldSevenToZero && bit == 7 {
				bit = 0
			}
			out.bits |= 1 << uint(bit)
		}
	}
	if out.bits == 0 {
		return cronField{}, errors.New("field matches no values")
	}
	return out, nil
}

func parseCronAtom(tok string, minVal, maxVal int, aliases map[string]int) (int, error) {
	if aliases != nil {
		if v, ok := aliases[strings.ToUpper(tok)]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(tok)
	if err != nil {
		return 0, fmt.Errorf("invalid value %q", tok)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d,%d]", v, minVal, maxVal)
	}
	return v, nil
}

func (s *CronSchedule) dayMatches(t time.Time) bool {
	domMatch := s.dom.match(t.Day())
	dowMatch := s.dow.match(int(t.Weekday()))
	if s.dom.wildcard && s.dow.wildcard {
		return true
	}
	if s.dom.wildcard {
		return dowMatch
	}
	if s.dow.wildcard {
		return domMatch
	}
	// Standard Vixie cron: if both DOM and DOW are restricted, match either.
	return domMatch || dowMatch
}

// Next returns the first scheduled time strictly after from.
// If no matching date exists within 5 years (e.g. Feb 30), returns zero time.
func (s *CronSchedule) Next(from time.Time) time.Time {
	if s == nil {
		return time.Time{}
	}
	// Start at the next whole minute strictly after from in from's timezone.
	t := time.Date(from.Year(), from.Month(), from.Day(), from.Hour(), from.Minute(), 0, 0, from.Location()).Add(time.Minute)
	if !t.After(from) {
		t = t.Add(time.Minute)
	}
	limitYear := t.Year() + 5

	for t.Year() <= limitYear {
		if !s.month.match(int(t.Month())) {
			// Advance to the 1st of next month at 00:00.
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !s.dayMatches(t) {
			// Advance to next day at 00:00.
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !s.hour.match(t.Hour()) {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, t.Location())
			continue
		}
		if !s.minute.match(t.Minute()) {
			t = t.Add(time.Minute)
			continue
		}
		return t
	}
	return time.Time{}
}

// NextRuns parses expr and returns the next count execution times strictly after from.
func NextRuns(expr string, from time.Time, count int) ([]time.Time, error) {
	sched, err := ParseCron(expr)
	if err != nil {
		return nil, err
	}
	if count <= 0 {
		return []time.Time{}, nil
	}
	runs := make([]time.Time, 0, count)
	cur := from
	for i := 0; i < count; i++ {
		next := sched.Next(cur)
		if next.IsZero() {
			if i == 0 {
				return nil, fmt.Errorf("%w: schedule never matches a valid calendar date", ErrInvalidCronExpr)
			}
			break
		}
		runs = append(runs, next)
		cur = next
	}
	return runs, nil
}

// DescribeCronZH parses expr and returns a concise human-readable Chinese description.
func DescribeCronZH(expr string) (string, error) {
	sched, err := ParseCron(expr)
	if err != nil {
		return "", err
	}
	return sched.DescribeZH(), nil
}

var weekdayNamesZH = []string{"周日", "周一", "周二", "周三", "周四", "周五", "周六"}

// DescribeZH returns a human-readable Chinese description of the parsed cron schedule.
func (s *CronSchedule) DescribeZH() string {
	if s == nil {
		return ""
	}
	m, h, dom, mon, dow := s.minute.raw, s.hour.raw, s.dom.raw, s.month.raw, s.dow.raw

	// Common high-frequency shortcuts
	if m == "*" && h == "*" && dom == "*" && mon == "*" && dow == "*" {
		return "每分钟执行"
	}
	if step, ok := strings.CutPrefix(m, "*/"); ok && h == "*" && dom == "*" && mon == "*" && dow == "*" {
		return fmt.Sprintf("每隔 %s 分钟执行", step)
	}
	if minVal, ok := singleInt(m); ok && h == "*" && dom == "*" && mon == "*" && dow == "*" {
		return fmt.Sprintf("每小时第 %02d 分执行", minVal)
	}
	if minVal, ok := singleInt(m); ok {
		if step, okH := strings.CutPrefix(h, "*/"); okH && dom == "*" && mon == "*" && dow == "*" {
			return fmt.Sprintf("每隔 %s 小时的第 %02d 分执行", step, minVal)
		}
	}

	timePart := describeTimeZH(m, h)

	if mon == "*" && dom == "*" && dow == "*" {
		return "每天 " + timePart + " 执行"
	}
	if mon == "*" && dom == "*" && dow != "*" {
		return fmt.Sprintf("每%s %s 执行", describeDOWZH(dow), timePart)
	}
	if mon == "*" && dom != "*" && dow == "*" {
		return fmt.Sprintf("每月 %s %s 执行", describeDOMZH(dom), timePart)
	}

	var parts []string
	if mon != "*" {
		parts = append(parts, describeMonthZH(mon))
	}
	if dom != "*" {
		parts = append(parts, describeDOMZH(dom))
	}
	if dow != "*" {
		parts = append(parts, "每"+describeDOWZH(dow))
	}
	parts = append(parts, timePart)
	return strings.Join(parts, " ") + " 执行"
}

func singleInt(raw string) (int, bool) {
	if strings.ContainsAny(raw, "*/-,") {
		return 0, false
	}
	v, err := strconv.Atoi(raw)
	return v, err == nil
}

func describeTimeZH(m, h string) string {
	mv, mOK := singleInt(m)
	hv, hOK := singleInt(h)
	if mOK && hOK {
		return fmt.Sprintf("%02d:%02d", hv, mv)
	}
	var parts []string
	switch {
	case h == "*":
		parts = append(parts, "每小时")
	case strings.HasPrefix(h, "*/"):
		parts = append(parts, fmt.Sprintf("每隔 %s 小时", strings.TrimPrefix(h, "*/")))
	default:
		parts = append(parts, h+" 点")
	}
	switch {
	case m == "*":
		parts = append(parts, "每分钟")
	case strings.HasPrefix(m, "*/"):
		parts = append(parts, fmt.Sprintf("每隔 %s 分钟", strings.TrimPrefix(m, "*/")))
	case mOK:
		parts = append(parts, fmt.Sprintf("第 %02d 分", mv))
	default:
		parts = append(parts, "第 "+m+" 分")
	}
	return strings.Join(parts, " ")
}

func describeDOMZH(dom string) string {
	if step, ok := strings.CutPrefix(dom, "*/"); ok {
		return fmt.Sprintf("每隔 %s 天", step)
	}
	return dom + " 日"
}

func describeMonthZH(mon string) string {
	if step, ok := strings.CutPrefix(mon, "*/"); ok {
		return fmt.Sprintf("每隔 %s 个月", step)
	}
	return mon + " 月"
}

func describeDOWZH(dow string) string {
	if v, ok := singleInt(dow); ok {
		if v == 7 {
			v = 0
		}
		if v >= 0 && v < len(weekdayNamesZH) {
			return weekdayNamesZH[v]
		}
	}
	if !strings.Contains(dow, ",") && !strings.Contains(dow, "/") && strings.Contains(dow, "-") {
		bounds := strings.Split(dow, "-")
		if len(bounds) == 2 {
			a, okA := singleInt(bounds[0])
			b, okB := singleInt(bounds[1])
			if okA && okB {
				if a == 7 {
					a = 0
				}
				if b == 7 {
					b = 0
				}
				if a >= 0 && a < 7 && b >= 0 && b < 7 {
					return weekdayNamesZH[a] + "至" + weekdayNamesZH[b]
				}
			}
		}
	}
	parts := strings.Split(dow, ",")
	names := make([]string, 0, len(parts))
	for _, p := range parts {
		if v, ok := singleInt(p); ok {
			if v == 7 {
				v = 0
			}
			if v >= 0 && v < 7 {
				names = append(names, weekdayNamesZH[v])
				continue
			}
		}
		names = append(names, "星期("+p+")")
	}
	return strings.Join(names, "、")
}
