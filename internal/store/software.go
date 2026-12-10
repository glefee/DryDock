package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"drydock/internal/software"
)

// SoftwareAge is how old the software of a machine may be before it is
// collected again.
const SoftwareAge = 24 * time.Hour

// Software is what the last collection found on a machine.
type Software struct {
	// CollectedAt is nil when nothing was ever collected.
	CollectedAt *time.Time
	// Error is the code of the last failed collection, empty after a success.
	Error      string
	OSID       string
	OSVersion  string
	Packages   int
	Stacks     []software.Stack
	Services   []software.Service
	Containers []software.Container
	Images     []Image
}

// Image is a container image of a machine, with what is known of its content.
type Image struct {
	Engine     string
	ID         string
	Repository string
	Tag        string
	Digest     string
	Owner      string
	// OSID is the distribution of the image, empty when its content is unknown.
	OSID string
	// Packages counts the packages found inside the image.
	Packages int
}

// ImageContent is the package list of an image of a machine.
type ImageContent struct {
	Name      string
	OSID      string
	OSVersion string
	Packages  []software.Package
}

// ReplaceSoftware stores what a collection found, in place of what was known.
func (s *Store) ReplaceSoftware(ctx context.Context, machineID uuid.UUID, inv *software.Inventory, stacks []software.Stack, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE machines SET software_at = now(), software_tried_at = now(), software_error = '', os_id = $2,
			       os_version = CASE WHEN $3 <> '' THEN $3 ELSE os_version END,
			       kernel = CASE WHEN $4 <> '' THEN $4 ELSE kernel END,
			       reboot_required = $5, reboot_packages = $6, restart_services = $7
			WHERE id = $1 AND archived_at IS NULL RETURNING name`,
			machineID, inv.OSID, inv.OSVersion, inv.Kernel, inv.Reboot, nonNil(inv.RebootPackages), inv.RestartServices).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		for _, table := range []string{"machine_packages", "machine_services", "machine_stacks", "machine_containers", "machine_images", "machine_image_contents"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE machine_id = $1`, machineID); err != nil {
				return err
			}
		}
		copies := []struct {
			table   string
			columns []string
			rows    [][]any
		}{
			{"machine_packages", []string{"machine_id", "manager", "name", "epoch", "version", "release", "arch", "source"}, nil},
			{"machine_services", []string{"machine_id", "name", "running", "enabled"}, nil},
			{"machine_stacks", []string{"machine_id", "stack", "name", "version", "running"}, nil},
			{"machine_containers", []string{"machine_id", "position", "engine", "container_id", "name", "image", "state", "owner"}, nil},
			{"machine_images", []string{"machine_id", "position", "engine", "image_id", "repository", "tag", "digest", "owner"}, nil},
			{"machine_image_contents", []string{"machine_id", "image_id", "os_id", "os_version"}, nil},
			{"machine_image_packages", []string{"machine_id", "image_id", "manager", "name", "epoch", "version", "arch", "source"}, nil},
		}
		for _, p := range inv.Packages {
			copies[0].rows = append(copies[0].rows, []any{machineID, p.Manager, p.Name, p.Epoch, p.Version, p.Release, p.Arch, p.Source})
		}
		for _, v := range inv.Services {
			copies[1].rows = append(copies[1].rows, []any{machineID, v.Name, v.Running, v.Enabled})
		}
		for _, k := range stacks {
			copies[2].rows = append(copies[2].rows, []any{machineID, k.ID, k.Name, k.Version, k.Running})
		}
		for i, c := range inv.Containers {
			copies[3].rows = append(copies[3].rows, []any{machineID, i, c.Engine, c.ID, c.Name, c.Image, c.State, c.Owner})
		}
		for i, m := range inv.Images {
			copies[4].rows = append(copies[4].rows, []any{machineID, i, m.Engine, m.ID, m.Repository, m.Tag, m.Digest, m.Owner})
		}
		for _, content := range inv.Contents {
			copies[5].rows = append(copies[5].rows, []any{machineID, content.ImageID, content.OSID, content.OSVersion})
			for _, p := range content.Packages {
				copies[6].rows = append(copies[6].rows, []any{machineID, content.ImageID, p.Manager, p.Name, p.Epoch, p.Version, p.Arch, p.Source})
			}
		}
		for _, c := range copies {
			if _, err := tx.CopyFrom(ctx, pgx.Identifier{c.table}, c.columns, pgx.CopyFromRows(c.rows)); err != nil {
				return err
			}
		}
		event.Detail = map[string]string{
			"machine": machineID.String(), "packages": strconv.Itoa(len(inv.Packages)), "containers": strconv.Itoa(len(inv.Containers)),
		}
		return nil
	})
	return passthrough("replace software", err)
}

// FailSoftware records a collection that failed; what was known is kept.
func (s *Store) FailSoftware(ctx context.Context, machineID uuid.UUID, code string, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE machines SET software_tried_at = now(), software_error = $2 WHERE id = $1 RETURNING name`, machineID, code).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"machine": machineID.String(), "error": code}
		return err
	})
	return passthrough("fail software", err)
}

// DueSoftware returns the machines whose software is to collect: reachable
// through the audit wrapper and not tried for a day.
func (s *Store) DueSoftware(ctx context.Context, limit int) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id FROM machines
		WHERE archived_at IS NULL AND host_key IS NOT NULL AND sudo_profile IN ('audit', 'remediation')
		  AND (software_tried_at IS NULL OR software_tried_at <= now() - $2::interval)
		ORDER BY software_tried_at NULLS FIRST, id LIMIT $1`, limit, SoftwareAge.String())
	if err != nil {
		return nil, fmt.Errorf("list due software: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return nil, fmt.Errorf("list due software: %w", err)
	}
	return ids, nil
}

// Software returns what is known of the software of a machine, without its packages.
func (s *Store) Software(ctx context.Context, machineID uuid.UUID) (Software, error) {
	var out Software
	err := s.pool.QueryRow(ctx, `
		SELECT software_at, software_error, os_id, os_version, (SELECT count(*) FROM machine_packages p WHERE p.machine_id = m.id)
		FROM machines m WHERE id = $1`, machineID).Scan(&out.CollectedAt, &out.Error, &out.OSID, &out.OSVersion, &out.Packages)
	if errors.Is(err, pgx.ErrNoRows) {
		return Software{}, ErrNotFound
	}
	if err != nil {
		return Software{}, fmt.Errorf("read software: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `SELECT stack, name, version, running FROM machine_stacks WHERE machine_id = $1 ORDER BY lower(name)`, machineID)
	if out.Stacks, err = pgx.CollectRows(rows, pgx.RowToStructByPos[software.Stack]); err != nil {
		return Software{}, fmt.Errorf("read stacks: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT name, running, enabled FROM machine_services WHERE machine_id = $1 ORDER BY name`, machineID)
	if out.Services, err = pgx.CollectRows(rows, pgx.RowToStructByPos[software.Service]); err != nil {
		return Software{}, fmt.Errorf("read services: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT engine, container_id, name, image, state, owner FROM machine_containers WHERE machine_id = $1 ORDER BY position`, machineID)
	if out.Containers, err = pgx.CollectRows(rows, pgx.RowToStructByPos[software.Container]); err != nil {
		return Software{}, fmt.Errorf("read containers: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `
		SELECT i.engine, i.image_id, i.repository, i.tag, i.digest, i.owner, coalesce(c.os_id, ''),
		       (SELECT count(*) FROM machine_image_packages p WHERE p.machine_id = i.machine_id AND p.image_id = i.image_id AND i.owner = '' AND i.engine = 'podman')
		FROM machine_images i
		LEFT JOIN machine_image_contents c ON c.machine_id = i.machine_id AND c.image_id = i.image_id AND i.owner = '' AND i.engine = 'podman'
		WHERE i.machine_id = $1 ORDER BY i.position`, machineID)
	if out.Images, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Image]); err != nil {
		return Software{}, fmt.Errorf("read images: %w", err)
	}
	return out, nil
}

// Packages returns the packages of a machine, by name.
func (s *Store) Packages(ctx context.Context, machineID uuid.UUID) ([]software.Package, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT manager, name, epoch, version, release, arch, source FROM machine_packages WHERE machine_id = $1 ORDER BY lower(name), arch`, machineID)
	packages, err := pgx.CollectRows(rows, pgx.RowToStructByPos[software.Package])
	if err != nil {
		return nil, fmt.Errorf("read packages: %w", err)
	}
	return packages, nil
}

// ImageContent returns the packages a machine found inside one of its images.
func (s *Store) ImageContent(ctx context.Context, machineID uuid.UUID, imageID string) (ImageContent, error) {
	var out ImageContent
	err := s.pool.QueryRow(ctx, `
		SELECT c.os_id, c.os_version, coalesce((
			SELECT i.repository || CASE WHEN i.tag <> '' THEN ':' || i.tag ELSE '' END FROM machine_images i
			WHERE i.machine_id = c.machine_id AND i.image_id = c.image_id AND i.repository <> '' ORDER BY i.position LIMIT 1), c.image_id)
		FROM machine_image_contents c WHERE c.machine_id = $1 AND c.image_id = $2`, machineID, imageID).Scan(&out.OSID, &out.OSVersion, &out.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		return ImageContent{}, ErrNotFound
	}
	if err != nil {
		return ImageContent{}, fmt.Errorf("read image content: %w", err)
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT manager, name, epoch, version, '' AS release, arch, source FROM machine_image_packages
		WHERE machine_id = $1 AND image_id = $2 ORDER BY lower(name), arch`, machineID, imageID)
	if out.Packages, err = pgx.CollectRows(rows, pgx.RowToStructByPos[software.Package]); err != nil {
		return ImageContent{}, fmt.Errorf("read image packages: %w", err)
	}
	return out, nil
}

// SoftwareHit is a place where a piece of software was found.
type SoftwareHit struct {
	MachineID   uuid.UUID
	MachineName string
	// Kind is "stack", "package", "container", "image" or "image_package".
	Kind    string
	Name    string
	Version string
	// Running is set for a stack whose service runs and for a running container.
	Running bool
	// Image names the image a package was found in.
	Image string
}

// SearchSoftware finds, on the machines that are not archived, the stacks,
// packages, containers and images whose name holds query.
func (s *Store) SearchSoftware(ctx context.Context, query string, limit int) ([]SoftwareHit, error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT h.machine_id, m.name, h.kind, h.name, h.version, h.running, h.image FROM (
			SELECT machine_id, 'stack' AS kind, 0 AS rank, name, version, running, '' AS image FROM machine_stacks
			 WHERE strpos(lower(name), $1) > 0 OR strpos(stack, $1) > 0
			UNION ALL
			SELECT machine_id, 'package', 1, name,
			       CASE WHEN epoch > 0 THEN epoch || ':' ELSE '' END || version || CASE WHEN release <> '' THEN '-' || release ELSE '' END, false, ''
			  FROM machine_packages WHERE strpos(lower(name), $1) > 0
			UNION ALL
			SELECT machine_id, 'container', 2, name, image, state = 'running', '' FROM machine_containers
			 WHERE strpos(lower(name), $1) > 0 OR strpos(lower(image), $1) > 0
			UNION ALL
			SELECT machine_id, 'image', 3, repository, tag, false, '' FROM machine_images WHERE strpos(lower(repository), $1) > 0
			UNION ALL
			SELECT p.machine_id, 'image_package', 4, p.name, CASE WHEN p.epoch > 0 THEN p.epoch || ':' ELSE '' END || p.version, false,
			       coalesce((SELECT i.repository || CASE WHEN i.tag <> '' THEN ':' || i.tag ELSE '' END FROM machine_images i
			                  WHERE i.machine_id = p.machine_id AND i.image_id = p.image_id AND i.repository <> '' ORDER BY i.position LIMIT 1), p.image_id)
			  FROM machine_image_packages p WHERE strpos(lower(p.name), $1) > 0
		) h JOIN machines m ON m.id = h.machine_id
		WHERE m.archived_at IS NULL
		ORDER BY h.rank, lower(h.name), lower(m.name), h.version LIMIT $2`, query, limit)
	hits, err := pgx.CollectRows(rows, pgx.RowToStructByPos[SoftwareHit])
	if err != nil {
		return nil, fmt.Errorf("search software: %w", err)
	}
	return hits, nil
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}
