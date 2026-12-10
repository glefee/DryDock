package store

import (
	"testing"
	"time"
)

func TestLastSlot(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time {
		v, err := time.ParseInLocation("2006-01-02 15:04", s, paris)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		now        string
		day, start int
		want       string
	}{
		// Tuesday 8 December 2026.
		{"2026-12-08 10:00", 1, 8 * 60, "2026-12-07 08:00"},
		{"2026-12-08 10:00", 2, 9 * 60, "2026-12-08 09:00"},
		{"2026-12-08 10:00", 2, 11 * 60, "2026-12-01 11:00"},
		{"2026-12-08 10:00", 7, 23*60 + 30, "2026-12-06 23:30"},
		{"2026-12-08 10:00", 3, 0, "2026-12-02 00:00"},
		// Across the change to summer time, on Sunday 29 March 2026.
		{"2026-03-30 07:00", 7, 3 * 60, "2026-03-29 03:00"},
	} {
		if got := LastSlot(at(c.now), c.day, c.start, paris); !got.Equal(at(c.want)) {
			t.Errorf("LastSlot(%s, %d, %d) = %s, want %s", c.now, c.day, c.start, got.In(paris), c.want)
		}
	}
}
