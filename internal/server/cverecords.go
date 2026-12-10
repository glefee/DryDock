package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"drydock/internal/vulnfeed"
)

const (
	// DefaultCVEURL is the CVE Services API of MITRE: "<CVE>/<id>" is fetched.
	DefaultCVEURL = "https://cveawg.mitre.org/api/cve"
	// A record is read again after a month: descriptions and references change.
	cveRecordAge = 30 * 24 * time.Hour
	// Records are read slowly, the most urgent first, a few hundred at a time.
	cveRecordBatch = 400
	cveRecordPause = 250 * time.Millisecond
)

// errNoRecord reports a CVE the list does not know.
var errNoRecord = errors.New("no such cve record")

// record fetches the record of a CVE from the CVE List.
func (f *Feeds) record(ctx context.Context, cve string) (*vulnfeed.CVERecord, error) {
	if f.urls.CVE == "" {
		return nil, errors.New("cve records are not read")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.urls.CVE+"/"+url.PathEscape(cve), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "drydock")
	req.Header.Set("Accept", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errNoRecord
	default:
		return nil, errors.New("cve record: " + resp.Status)
	}
	r, err := vulnfeed.ReadCVERecord(resp.Body, cve)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Describe reads the record of a CVE now and keeps it.
func (f *Feeds) Describe(ctx context.Context, cve string) error {
	r, err := f.record(ctx, cve)
	switch {
	case errors.Is(err, errNoRecord):
		return f.db.PutCVERecord(ctx, cve, nil)
	case err != nil:
		return err
	}
	return f.db.PutCVERecord(ctx, cve, r)
}

// describe reads the records of the CVEs of the fleet that are missing or
// old, and returns an error code when the list cannot be read.
func (f *Feeds) describe(ctx context.Context) string {
	if f.urls.CVE == "" {
		return ""
	}
	cves, err := f.db.CVEsToDescribe(ctx, cveRecordAge, cveRecordBatch)
	if err != nil {
		return "internal"
	}
	read, failed := 0, 0
	for i, cve := range cves {
		if i > 0 {
			select {
			case <-ctx.Done():
				return "unreachable"
			case <-time.After(cveRecordPause):
			}
		}
		if err := f.Describe(ctx, cve); err != nil {
			failed++
			// The list is down or refuses us: the next synchronisation goes on.
			if failed >= 5 && read == 0 {
				return "unreachable"
			}
			continue
		}
		read++
	}
	kept, err := f.db.CVERecordCount(ctx)
	if err != nil {
		return "internal"
	}
	if err := f.db.RecordFeed(ctx, "cve", kept); err != nil {
		return "internal"
	}
	return ""
}
