package maintenance

import (
	"testing"
	"time"
)

func at(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestOpen(t *testing.T) {
	// Tuesday and Thursday, 22:00 to 01:00 in Paris.
	w := Window{Days: []int{2, 4}, Start: 22 * 60, Duration: 180, TimeZone: "Europe/Paris"}
	for value, want := range map[string]bool{
		"2026-12-08T21:30:00Z": true,  // Tuesday 22:30 in Paris (UTC+1)
		"2026-12-08T20:59:00Z": false, // Tuesday 21:59
		"2026-12-08T23:30:00Z": true,  // Wednesday 00:30: the Tuesday window runs past midnight
		"2026-12-09T00:00:00Z": false, // Wednesday 01:00: closed
		"2026-12-09T21:30:00Z": false, // Wednesday 22:30
		"2026-12-10T21:00:00Z": true,  // Thursday 22:00
		// Summer time: Tuesday 22:30 in Paris is 20:30 UTC.
		"2026-07-07T20:30:00Z": true,
		"2026-07-07T21:30:00Z": true,
		"2026-07-07T19:59:00Z": false,
	} {
		if got := w.Open(at(t, value)); got != want {
			t.Errorf("Open(%s) = %v, want %v", value, got, want)
		}
	}
	sunday := Window{Days: []int{7}, Start: 0, Duration: 1440, TimeZone: "UTC"}
	if !sunday.Open(at(t, "2026-12-13T12:00:00Z")) || sunday.Open(at(t, "2026-12-12T12:00:00Z")) {
		t.Error("ISO weekday 7 is not Sunday")
	}
}

func TestValidateAndAllowed(t *testing.T) {
	for name, w := range map[string]Window{
		"no day":     {Start: 0, Duration: 60, TimeZone: "UTC"},
		"day 0":      {Days: []int{0}, Start: 0, Duration: 60, TimeZone: "UTC"},
		"day 8":      {Days: []int{8}, Start: 0, Duration: 60, TimeZone: "UTC"},
		"too short":  {Days: []int{1}, Start: 0, Duration: 5, TimeZone: "UTC"},
		"too long":   {Days: []int{1}, Start: 0, Duration: 2000, TimeZone: "UTC"},
		"late start": {Days: []int{1}, Start: 1440, Duration: 60, TimeZone: "UTC"},
		"no zone":    {Days: []int{1}, Start: 0, Duration: 60},
		"local":      {Days: []int{1}, Start: 0, Duration: 60, TimeZone: "Local"},
		"bad zone":   {Days: []int{1}, Start: 0, Duration: 60, TimeZone: "../../etc/passwd"},
	} {
		if _, err := w.Validate(); err == nil {
			t.Errorf("%s: window accepted", name)
		}
		if w.Open(time.Now()) {
			t.Errorf("%s: an invalid window is open", name)
		}
	}
	now := at(t, "2026-12-08T12:00:00Z")
	if !Allowed(nil, now) {
		t.Error("no window must allow everything")
	}
	closed := []Window{{Days: []int{7}, Start: 0, Duration: 60, TimeZone: "UTC"}}
	if Allowed(closed, now) {
		t.Error("a change was allowed outside every window")
	}
	open := []Window{closed[0], {Days: []int{2}, Start: 11 * 60, Duration: 120, TimeZone: "UTC"}}
	if !Allowed(open, now) {
		t.Error("a change was refused inside a window")
	}
	if next := Next(closed, now); !next.Equal(at(t, "2026-12-13T00:00:00Z")) {
		t.Errorf("Next = %v", next)
	}
	if !Next(nil, now).IsZero() {
		t.Error("Next without a window")
	}
}
