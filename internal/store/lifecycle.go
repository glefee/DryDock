package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/software"
	"drydock/internal/vercmp"
	"drydock/internal/vulnfeed"
)

// ReplaceEOL stores the support dates of a product's releases.
func (s *Store) ReplaceEOL(ctx context.Context, product string, cycles []vulnfeed.Cycle) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("replace end of life: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	batch := &pgx.Batch{}
	batch.Queue(`DELETE FROM eol_cycles WHERE product = $1`, product)
	date := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	for _, c := range cycles {
		batch.Queue(`INSERT INTO eol_cycles (product, cycle, eol, active_support, latest) VALUES ($1, $2, $3, $4, $5)`,
			product, c.Name, date(c.EOL), date(c.ActiveSupport), c.Latest)
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("replace end of life: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("replace end of life: %w", err)
	}
	return nil
}

// Support is the support status of a distribution release.
type Support struct {
	Product string
	Cycle   string
	// Known is false when the release is absent from the dates read.
	Known bool
	// EOL is when security support ends, nil when no date is announced.
	EOL           *time.Time
	ActiveSupport *time.Time
	Latest        string
}

// Lifecycle is what a machine needs besides fixes: support, reboot, restarts.
type Lifecycle struct {
	MachineID   uuid.UUID
	MachineName string
	OSName      string
	OSID        string
	OSVersion   string
	// Support is nil for a distribution Drydock has no dates for.
	Support *Support
	// RunningKernel is what "uname -r" said; NewestKernel the newest
	// installed kernel package, empty when the machine has none Drydock reads.
	RunningKernel string
	NewestKernel  string
	// Reboot is what the machine said, nil when it cannot tell. Drydock
	// also counts a newer kernel than the running one as a reboot.
	Reboot          *bool
	RebootPackages  []string
	RestartServices []string
	CollectedAt     *time.Time
	// Updates counts the packages of the machine itself that an update would
	// raise: those whose fix is installed but not running wait for a reboot.
	Updates int
	// Images are the distributions of its container images.
	Images []ImageSupport
}

// ImageSupport is the support status of the distribution of an image.
type ImageSupport struct {
	Image     string
	OSID      string
	OSVersion string
	Support   *Support
}

// RebootNeeded says whether the machine waits for a reboot, by its own
// account or because its newest kernel is not the one that runs.
func (l Lifecycle) RebootNeeded() bool {
	return (l.Reboot != nil && *l.Reboot) || l.KernelPending()
}

// KernelPending reports an installed kernel newer than the running one.
func (l Lifecycle) KernelPending() bool {
	return l.NewestKernel != "" && l.RunningKernel != "" && l.NewestKernel != l.RunningKernel
}

// Lifecycles returns the lifecycle of the machines that are not archived,
// of one machine when machineID is set.
func (s *Store) Lifecycles(ctx context.Context, machineID *uuid.UUID) ([]Lifecycle, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT m.id, m.name, m.os_name, m.os_id, m.os_version, m.kernel, m.reboot_required, m.reboot_packages, m.restart_services, m.software_at
		FROM machines m WHERE m.archived_at IS NULL AND ($1::uuid IS NULL OR m.id = $1) ORDER BY lower(m.name)`, machineID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Lifecycle, error) {
		var l Lifecycle
		err := row.Scan(&l.MachineID, &l.MachineName, &l.OSName, &l.OSID, &l.OSVersion, &l.RunningKernel, &l.Reboot, &l.RebootPackages, &l.RestartServices, &l.CollectedAt)
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("list lifecycles: %w", err)
	}
	support, err := s.supports(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		l := &list[i]
		l.Support = support(l.OSID, l.OSVersion)
		if l.NewestKernel, err = s.newestKernel(ctx, l.MachineID); err != nil {
			return nil, err
		}
		pending, _, err := s.PendingUpdates(ctx, l.MachineID, nil)
		if err != nil {
			return nil, err
		}
		l.Updates = len(pending)
		rows, _ := s.pool.Query(ctx, `
			SELECT coalesce((SELECT i.repository || CASE WHEN i.tag <> '' THEN ':' || i.tag ELSE '' END FROM machine_images i
			                  WHERE i.machine_id = c.machine_id AND i.image_id = c.image_id AND i.repository <> '' ORDER BY i.position LIMIT 1), c.image_id),
			       c.os_id, c.os_version
			FROM machine_image_contents c WHERE c.machine_id = $1 ORDER BY 1`, l.MachineID)
		images, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ImageSupport, error) {
			var i ImageSupport
			err := row.Scan(&i.Image, &i.OSID, &i.OSVersion)
			return i, err
		})
		if err != nil {
			return nil, fmt.Errorf("list image lifecycles: %w", err)
		}
		for j := range images {
			images[j].Support = support(images[j].OSID, images[j].OSVersion)
		}
		l.Images = images
	}
	return list, nil
}

// supports reads every support date once and returns a lookup.
func (s *Store) supports(ctx context.Context) (func(osID, osVersion string) *Support, error) {
	rows, _ := s.pool.Query(ctx, `SELECT product, cycle, eol, active_support, latest FROM eol_cycles`)
	known := map[string]Support{}
	var product, cycle, latest string
	var eol, active *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&product, &cycle, &eol, &active, &latest}, func() error {
		known[product+"\x00"+cycle] = Support{Product: product, Cycle: cycle, Known: true, EOL: eol, ActiveSupport: active, Latest: latest}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read end of life: %w", err)
	}
	products := map[string]bool{}
	for key := range known {
		products[strings.SplitN(key, "\x00", 2)[0]] = true
	}
	return func(osID, osVersion string) *Support {
		product, cycle, ok := vulnfeed.Product(osID, osVersion)
		if !ok {
			return nil
		}
		if s, found := known[product+"\x00"+cycle]; found {
			return &s
		}
		// The product was read and does not list the release: it is unknown to it.
		if products[product] {
			return &Support{Product: product, Cycle: cycle}
		}
		return nil
	}, nil
}

// newestKernel returns "version-release.arch" of the newest kernel package
// of an rpm machine, as "uname -r" would print it once booted.
func (s *Store) newestKernel(ctx context.Context, machineID uuid.UUID) (string, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT manager, name, epoch, version, release, arch, source FROM machine_packages
		WHERE machine_id = $1 AND manager = 'rpm' AND name IN ('kernel-core', 'kernel', 'kernel-uek-core', 'kernel-uek')`, machineID)
	packages, err := pgx.CollectRows(rows, pgx.RowToStructByPos[software.Package])
	if err != nil {
		return "", fmt.Errorf("read kernels: %w", err)
	}
	var newest software.Package
	for _, p := range packages {
		if c, _ := vercmp.Compare("rpm", p.EVR(), newest.EVR()); newest.Name == "" || c > 0 {
			newest = p
		}
	}
	if newest.Name == "" {
		return "", nil
	}
	return newest.Version + "-" + newest.Release + "." + newest.Arch, nil
}

// ProductsInUse returns the endoflife.date products of the distributions
// of the machines and of their images.
func (s *Store) ProductsInUse(ctx context.Context) ([]string, error) {
	releases, err := s.ReleasesInUse(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, r := range releases {
		if product, _, ok := vulnfeed.Product(r.OSID, r.OSVersion); ok && !seen[product] {
			seen[product] = true
			out = append(out, product)
		}
	}
	return out, nil
}
