// Package maintenance tells whether a time falls in a maintenance window.
package maintenance

import (
	"errors"
	"slices"
	"time"
)

// ErrInvalid reports a window that cannot be.
var ErrInvalid = errors.New("invalid maintenance window")

// Window repeats every week, on the days given, in a time zone.
type Window struct {
	// Days are ISO weekdays: 1 is Monday, 7 is Sunday.
	Days []int
	// Start is in minutes after midnight, Duration in minutes.
	Start    int
	Duration int
	TimeZone string
}

// Validate checks a window and returns its location.
func (w Window) Validate() (*time.Location, error) {
	if len(w.Days) == 0 || len(w.Days) > 7 || w.Start < 0 || w.Start > 1439 || w.Duration < 15 || w.Duration > 1440 {
		return nil, ErrInvalid
	}
	for _, d := range w.Days {
		if d < 1 || d > 7 {
			return nil, ErrInvalid
		}
	}
	// "Local" would follow the server, not the machines: a zone is named.
	if w.TimeZone == "" || w.TimeZone == "Local" {
		return nil, ErrInvalid
	}
	loc, err := time.LoadLocation(w.TimeZone)
	if err != nil {
		return nil, ErrInvalid
	}
	return loc, nil
}

func isoDay(t time.Time) int {
	if d := int(t.Weekday()); d != 0 {
		return d
	}
	return 7
}

// Open reports whether t falls in the window. A window that starts late in
// the evening may run past midnight: it belongs to the day it starts.
func (w Window) Open(t time.Time) bool {
	loc, err := w.Validate()
	if err != nil {
		return false
	}
	local := t.In(loc)
	for back := 0; back <= 1; back++ {
		day := local.AddDate(0, 0, -back)
		if !slices.Contains(w.Days, isoDay(day)) {
			continue
		}
		start := time.Date(day.Year(), day.Month(), day.Day(), w.Start/60, w.Start%60, 0, 0, loc)
		if !local.Before(start) && local.Before(start.Add(time.Duration(w.Duration)*time.Minute)) {
			return true
		}
	}
	return false
}

// Allowed reports whether a change may happen at t: always when there is no
// window, otherwise only inside one of them.
func Allowed(windows []Window, t time.Time) bool {
	if len(windows) == 0 {
		return true
	}
	return slices.ContainsFunc(windows, func(w Window) bool { return w.Open(t) })
}

// Next returns when the first of the windows opens after t, scanning two
// weeks ahead; the zero time when none does.
func Next(windows []Window, t time.Time) time.Time {
	var best time.Time
	for _, w := range windows {
		loc, err := w.Validate()
		if err != nil {
			continue
		}
		local := t.In(loc)
		for ahead := 0; ahead <= 14; ahead++ {
			day := local.AddDate(0, 0, ahead)
			if !slices.Contains(w.Days, isoDay(day)) {
				continue
			}
			start := time.Date(day.Year(), day.Month(), day.Day(), w.Start/60, w.Start%60, 0, 0, loc)
			if start.After(t) {
				if best.IsZero() || start.Before(best) {
					best = start
				}
				break
			}
		}
	}
	return best
}
