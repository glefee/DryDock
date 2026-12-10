package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"drydock/internal/store"
	"drydock/internal/vulnfeed"
)

// Default addresses of the public feeds.
const (
	DefaultOSVURL  = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

const (
	feedInterval = 24 * time.Hour
	feedTimeout  = 30 * time.Minute
	// A feed is written to a temporary file before it is read: both are bounded.
	maxFeedBytes = 1 << 30
)

// FeedURLs are the addresses the feeds are read from. A mirror may replace
// each of them.
type FeedURLs struct {
	// OSV is the base address: "<OSV>/<feed>/all.zip" is fetched.
	OSV  string
	KEV  string
	EPSS string
	// EOL is the base address of the endoflife.date API: "<EOL>/<product>/" is fetched.
	EOL string
	// CVE is the base address of the CVE Services API: "<CVE>/<id>" is fetched.
	CVE string
}

// FeedDatabase is what the feeds need from the persistence layer.
type FeedDatabase interface {
	MatchDatabase
	ReleasesInUse(ctx context.Context) ([]store.Release, error)
	ReplaceAdvisories(ctx context.Context, feed string, ecosystems []string, advisories []vulnfeed.Advisory) error
	ReplaceExploited(ctx context.Context, list []vulnfeed.Exploited) error
	ReplaceScores(ctx context.Context, scores []vulnfeed.Score) error
	KnownCVEs(ctx context.Context) (map[string]bool, error)
	FailFeed(ctx context.Context, name, code string) error
	Feeds(ctx context.Context) ([]store.Feed, error)
	MachinesWithSoftware(ctx context.Context) ([]uuid.UUID, error)
	ProductsInUse(ctx context.Context) ([]string, error)
	ReplaceEOL(ctx context.Context, product string, cycles []vulnfeed.Cycle) error
	RecordFeed(ctx context.Context, name string, entries int) error
	CVEsToDescribe(ctx context.Context, staleAfter time.Duration, limit int) ([]string, error)
	CVERecordCount(ctx context.Context) (int, error)
	PutCVERecord(ctx context.Context, cve string, r *vulnfeed.CVERecord) error
}

// Feeds fetches the vulnerability feeds and matches them with the fleet.
type Feeds struct {
	db      FeedDatabase
	urls    FeedURLs
	client  *http.Client
	trigger chan struct{}
	mu      sync.Mutex
	// alerter is told when the findings may have changed.
	alerter *Alerter
	logger  *slog.Logger
}

// WatchAlerts makes each synchronisation ask for an evaluation of the alerts.
func (f *Feeds) WatchAlerts(a *Alerter) { f.alerter = a }

// NewFeeds returns the feeds; a nil client is one that only follows
// redirections to https addresses.
func NewFeeds(db FeedDatabase, urls FeedURLs, client *http.Client) *Feeds {
	if client == nil {
		client = &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 3 {
				return errors.New("redirection refused")
			}
			return nil
		}}
	}
	return &Feeds{db: db, urls: urls, client: client, trigger: make(chan struct{}, 1), logger: slog.New(slog.DiscardHandler)}
}

// Trigger asks for a synchronisation soon; it does not wait for it.
func (f *Feeds) Trigger() {
	select {
	case f.trigger <- struct{}{}:
	default:
	}
}

// Run synchronises once a day and when triggered, until ctx is done.
func (f *Feeds) Run(ctx context.Context, logger *slog.Logger) {
	f.mu.Lock()
	f.logger = logger
	f.mu.Unlock()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if f.due(ctx) {
			if err := f.Sync(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("vulnerability feeds not synchronised", "error", err)
			}
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		case <-f.trigger:
			if err := f.Sync(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("vulnerability feeds not synchronised", "error", err)
			}
		}
	}
}

// due reports whether a feed was never tried or not for a day.
func (f *Feeds) due(ctx context.Context) bool {
	feeds, err := f.db.Feeds(ctx)
	if err != nil {
		return false
	}
	tried := map[string]*time.Time{}
	for _, feed := range feeds {
		tried[feed.Name] = feed.TriedAt
	}
	for _, name := range []string{"kev", "epss", "endoflife"} {
		if at := tried[name]; at == nil || time.Since(*at) >= feedInterval {
			return true
		}
	}
	return false
}

// Covers reports whether the advisories of a release are loaded.
func (f *Feeds) Covers(ctx context.Context, osID, osVersion string) bool {
	name, ecosystem, ok := vulnfeed.Release(osID, osVersion)
	if !ok {
		return true
	}
	feeds, err := f.db.Feeds(ctx)
	if err != nil {
		return true
	}
	for _, feed := range feeds {
		if feed.Name != name {
			continue
		}
		for _, e := range feed.Ecosystems {
			if e == ecosystem {
				return true
			}
		}
	}
	return false
}

// Sync fetches every feed the fleet needs, then matches every machine. A
// feed that fails keeps what it had and does not stop the others.
func (f *Feeds) Sync(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()

	releases, err := f.db.ReleasesInUse(ctx)
	if err != nil {
		return err
	}
	wanted := map[string]map[string]bool{}
	for _, r := range releases {
		if feed, ecosystem, ok := vulnfeed.Release(r.OSID, r.OSVersion); ok {
			if wanted[feed] == nil {
				wanted[feed] = map[string]bool{}
			}
			wanted[feed][ecosystem] = true
		}
	}
	feeds := make([]string, 0, len(wanted))
	for feed := range wanted {
		feeds = append(feeds, feed)
	}
	sort.Strings(feeds)
	for _, feed := range feeds {
		if code := f.advisories(ctx, feed, wanted[feed]); code != "" {
			if err := f.fail(ctx, feed, code); err != nil {
				return err
			}
		}
	}
	if code := f.exploited(ctx); code != "" {
		if err := f.fail(ctx, "kev", code); err != nil {
			return err
		}
	}
	if code := f.scores(ctx); code != "" {
		if err := f.fail(ctx, "epss", code); err != nil {
			return err
		}
	}
	if f.urls.EOL != "" {
		if code := f.endOfLife(ctx); code != "" {
			if err := f.fail(ctx, "endoflife", code); err != nil {
				return err
			}
		}
	}
	machines, err := f.db.MachinesWithSoftware(ctx)
	if err != nil {
		return err
	}
	for _, id := range machines {
		if err := Match(ctx, f.db, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	f.alerter.Trigger()
	// The records only describe: they come last, once the findings are known.
	if code := f.describe(ctx); code != "" {
		if err := f.fail(ctx, "cve", code); err != nil {
			return err
		}
	}
	return nil
}

func (f *Feeds) advisories(ctx context.Context, feed string, ecosystems map[string]bool) string {
	file, size, code := f.download(ctx, f.urls.OSV+"/"+url.PathEscape(feed)+"/all.zip")
	if code != "" {
		return code
	}
	defer discard(file)
	var advisories []vulnfeed.Advisory
	err := vulnfeed.ReadOSV(file, size, func(e string) bool { return ecosystems[e] }, func(a vulnfeed.Advisory) error {
		advisories = append(advisories, a)
		return nil
	})
	// A feed without an advisory for these releases is a valid, empty answer
	// only if the archive itself was readable.
	if err != nil && len(advisories) == 0 {
		return "invalid"
	}
	kept := make([]string, 0, len(ecosystems))
	for e := range ecosystems {
		kept = append(kept, e)
	}
	sort.Strings(kept)
	if err := f.db.ReplaceAdvisories(ctx, feed, kept, advisories); err != nil {
		return "internal"
	}
	return ""
}

// endOfLife reads the support dates of every distribution in use. One
// product that fails makes the feed fail; the others are still stored.
func (f *Feeds) endOfLife(ctx context.Context) string {
	products, err := f.db.ProductsInUse(ctx)
	if err != nil {
		return "internal"
	}
	failed, read := "", 0
	for _, product := range products {
		file, _, code := f.download(ctx, f.urls.EOL+"/"+url.PathEscape(product)+"/")
		if code != "" {
			failed = code
			continue
		}
		cycles, err := vulnfeed.ReadEOL(file)
		discard(file)
		if err != nil {
			failed = "invalid"
			continue
		}
		if err := f.db.ReplaceEOL(ctx, product, cycles); err != nil {
			return "internal"
		}
		read++
	}
	if failed != "" {
		return failed
	}
	if err := f.db.RecordFeed(ctx, "endoflife", read); err != nil {
		return "internal"
	}
	return ""
}

func (f *Feeds) exploited(ctx context.Context) string {
	file, _, code := f.download(ctx, f.urls.KEV)
	if code != "" {
		return code
	}
	defer discard(file)
	list, err := vulnfeed.ReadKEV(file)
	if err != nil {
		return "invalid"
	}
	if err := f.db.ReplaceExploited(ctx, list); err != nil {
		return "internal"
	}
	return ""
}

func (f *Feeds) scores(ctx context.Context) string {
	known, err := f.db.KnownCVEs(ctx)
	if err != nil {
		return "internal"
	}
	file, _, code := f.download(ctx, f.urls.EPSS)
	if code != "" {
		return code
	}
	defer discard(file)
	var scores []vulnfeed.Score
	if err := vulnfeed.ReadEPSS(file, func(cve string) bool { return known[cve] }, func(s vulnfeed.Score) { scores = append(scores, s) }); err != nil {
		return "invalid"
	}
	if err := f.db.ReplaceScores(ctx, scores); err != nil {
		return "internal"
	}
	return ""
}

// fail records that a feed could not be read, and says so in the log.
func (f *Feeds) fail(ctx context.Context, feed, code string) error {
	f.logger.Warn("vulnerability feed not read", "feed", feed, "reason", code)
	return f.db.FailFeed(ctx, feed, code)
}

// download fetches an address into a temporary file, rewound, and returns
// an error code when it cannot.
func (f *Feeds) download(ctx context.Context, address string) (*os.File, int64, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, 0, "internal"
	}
	req.Header.Set("User-Agent", "drydock")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, "unreachable"
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Sprintf("http_%d", resp.StatusCode)
	}
	file, err := os.CreateTemp("", "drydock-feed-*")
	if err != nil {
		f.logger.Error("no room for a vulnerability feed: the temporary directory must be writable", "error", err)
		return nil, 0, "internal"
	}
	size, err := io.Copy(file, io.LimitReader(resp.Body, maxFeedBytes+1))
	switch {
	case err != nil:
		discard(file)
		return nil, 0, "unreachable"
	case size > maxFeedBytes:
		discard(file)
		return nil, 0, "too_large"
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		discard(file)
		return nil, 0, "internal"
	}
	return file, size, ""
}

func discard(file *os.File) {
	_ = file.Close()
	_ = os.Remove(file.Name())
}
