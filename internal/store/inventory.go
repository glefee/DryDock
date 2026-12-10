package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ErrConflict reports a name that is already taken.
var ErrConflict = errors.New("already exists")

// ErrInUse reports a record that others still reference.
var ErrInUse = errors.New("still in use")

// ErrInvalidReference reports an identity or a group that does not exist.
var ErrInvalidReference = errors.New("unknown reference")

// ErrManaged reports a change to a field that the source of a machine owns.
var ErrManaged = errors.New("managed by a source")

// ErrJumpChain reports a jump host that would need a jump host itself, or a
// machine that other machines already go through.
var ErrJumpChain = errors.New("one jump host only")

// mapConstraint turns PostgreSQL constraint violations into store errors.
func mapConstraint(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "23503":
			if strings.HasPrefix(pgErr.Message, "update or delete") {
				return ErrInUse
			}
			return ErrInvalidReference
		}
	}
	return err
}

// passthrough keeps nil and store errors as they are and wraps the others.
func passthrough(op string, err error) error {
	if err == nil {
		return nil
	}
	for _, known := range []error{ErrNotFound, ErrConflict, ErrInUse, ErrInvalidReference, ErrManaged, ErrJumpChain, ErrNotOwner, ErrNoAuthority, ErrNoBaseline, ErrBusy, ErrSamePerson, ErrChanged, ErrExpired, ErrNoRemediationProfile, ErrSecondPerson, ErrHasFix, ErrOutsideWindow, ErrCanary, ErrBatchHalted, ErrLastAdmin, ErrOwnChange, ErrTooManyKeys} {
		if errors.Is(err, known) {
			return known
		}
	}
	return fmt.Errorf("%s: %w", op, err)
}

// SSHIdentity is a key pair Drydock uses to reach machines.
type SSHIdentity struct {
	ID          uuid.UUID
	Name        string
	PublicKey   string
	Fingerprint string
	CreatedAt   time.Time
	Machines    int
	// Certified identities present a certificate of the SSH authority.
	Certified bool
}

// CreateSSHIdentity stores an identity whose private key is already sealed.
func (s *Store) CreateSSHIdentity(ctx context.Context, id SSHIdentity, sealedKey []byte, event AuditEvent) (SSHIdentity, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO ssh_identities (id, name, public_key, fingerprint, private_key)
			VALUES ($1, $2, $3, $4, $5) RETURNING created_at`,
			id.ID, id.Name, id.PublicKey, id.Fingerprint, sealedKey).Scan(&id.CreatedAt)
		return mapConstraint(err)
	})
	if err != nil {
		return SSHIdentity{}, passthrough("create ssh identity", err)
	}
	return id, nil
}

// ListSSHIdentities returns the identities, without their private keys.
func (s *Store) ListSSHIdentities(ctx context.Context) ([]SSHIdentity, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.name, i.public_key, i.fingerprint, i.created_at,
		       (SELECT count(*) FROM machines m WHERE m.identity_id = i.id AND m.archived_at IS NULL), i.certified
		FROM ssh_identities i ORDER BY lower(i.name)`)
	if err != nil {
		return nil, fmt.Errorf("list ssh identities: %w", err)
	}
	identities, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SSHIdentity, error) {
		var i SSHIdentity
		err := row.Scan(&i.ID, &i.Name, &i.PublicKey, &i.Fingerprint, &i.CreatedAt, &i.Machines, &i.Certified)
		return i, err
	})
	if err != nil {
		return nil, fmt.Errorf("list ssh identities: %w", err)
	}
	return identities, nil
}

// DeleteSSHIdentity removes an identity no machine uses.
func (s *Store) DeleteSSHIdentity(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM ssh_identities WHERE id = $1 RETURNING name`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		return mapConstraint(err)
	})
	if err != nil {
		return passthrough("delete ssh identity", err)
	}
	return nil
}

// MachineGroup is a named set of machines.
type MachineGroup struct {
	ID          uuid.UUID
	Name        string
	Description string
	Machines    int
	// Baseline is the profile the machines of the group are evaluated against.
	Baseline *Assignment
}

// CreateMachineGroup adds a group.
func (s *Store) CreateMachineGroup(ctx context.Context, name, description string, event AuditEvent) (MachineGroup, error) {
	group := MachineGroup{Name: name, Description: description}
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO machine_groups (name, description) VALUES ($1, $2) RETURNING id`, name, description).Scan(&group.ID)
		return mapConstraint(err)
	})
	if err != nil {
		return MachineGroup{}, passthrough("create machine group", err)
	}
	return group, nil
}

// ListMachineGroups returns the groups with their number of machines.
func (s *Store) ListMachineGroups(ctx context.Context) ([]MachineGroup, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT g.id, g.name, g.description,
		       (SELECT count(*) FROM machine_group_members gm JOIN machines m ON m.id = gm.machine_id
		         WHERE gm.group_id = g.id AND m.archived_at IS NULL),
		       (SELECT json_build_object('baselineId', g.baseline_id, 'profileId', g.profile_id, 'everyHours', g.every_hours, 'baselineName', b.name, 'profileTitle', p.title)
		          FROM baselines b JOIN baseline_profiles p ON p.baseline_id = b.id
		         WHERE b.id = g.baseline_id AND p.profile_id = g.profile_id)
		FROM machine_groups g ORDER BY lower(g.name)`)
	if err != nil {
		return nil, fmt.Errorf("list machine groups: %w", err)
	}
	groups, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (MachineGroup, error) {
		var g MachineGroup
		err := row.Scan(&g.ID, &g.Name, &g.Description, &g.Machines, &g.Baseline)
		return g, err
	})
	if err != nil {
		return nil, fmt.Errorf("list machine groups: %w", err)
	}
	return groups, nil
}

// DeleteMachineGroup removes a group; its machines are kept.
func (s *Store) DeleteMachineGroup(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM machine_groups WHERE id = $1 RETURNING name`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		return err
	})
	if err != nil {
		return passthrough("delete machine group", err)
	}
	return nil
}

// GroupRef names a group a machine belongs to.
type GroupRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	// FromSource is set when the source of the machine put it in the group.
	FromSource bool `json:"fromSource"`
}

// Machine is a host Drydock monitors.
type Machine struct {
	ID          uuid.UUID
	Name        string
	Address     string
	Port        int
	Username    string
	IdentityID  uuid.UUID
	Description string
	Tags        []string
	Groups      []GroupRef

	// HostKey is the key Drydock trusts; PresentedHostKey the last one seen.
	HostKey          *string
	PresentedHostKey *string

	Status      string
	CheckedAt   *time.Time
	SudoProfile string
	OSName      string
	OSVersion   string
	Kernel      string
	Arch        string
	CreatedAt   time.Time

	// SourceID is set on a machine read from an inventory source, which then
	// owns its name, its address, SourceTags and some of its groups.
	SourceID     *uuid.UUID
	SourceName   *string
	SourceTags   []string
	MissingSince *time.Time

	// Baseline is the profile the machine is evaluated against, its own or
	// the one of a group.
	Baseline *Assignment

	// Hypervisor is the machine that hosts this one, when it is known.
	Hypervisor *HypervisorRef
	// JumpHost is the machine Drydock goes through to reach this one.
	JumpHost *MachineRef
	// JumpFor counts the machines that go through this one.
	JumpFor int
}

// MachineRef names a machine.
type MachineRef struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// HypervisorRef names the host of a virtual machine and its domain there.
type HypervisorRef struct {
	ID     uuid.UUID `json:"id"`
	Name   string    `json:"name"`
	Domain string    `json:"domain"`
}

// MachineInput is what a user sets on a machine.
type MachineInput struct {
	Name        string
	Address     string
	Port        int
	Username    string
	IdentityID  uuid.UUID
	Description string
	Tags        []string
	GroupIDs    []uuid.UUID
	JumpHostID  *uuid.UUID
}

const machineColumns = `m.id, m.name, m.address, m.port, m.username, m.identity_id, m.description, m.tags,
	m.host_key, m.presented_host_key, m.status, m.checked_at, m.sudo_profile,
	m.os_name, m.os_version, m.kernel, m.arch, m.created_at,
	m.source_id, (SELECT s.name FROM inventory_sources s WHERE s.id = m.source_id), m.source_tags, m.missing_since,
	coalesce((SELECT json_agg(json_build_object('id', g.id, 'name', g.name, 'fromSource', gm.from_source) ORDER BY lower(g.name))
	            FROM machine_group_members gm JOIN machine_groups g ON g.id = gm.group_id
	           WHERE gm.machine_id = m.id), '[]'),
	` + assignmentJSON + `,
	(SELECT json_build_object('id', h.id, 'name', h.name, 'domain', m.hypervisor_domain) FROM machines h WHERE h.id = m.hypervisor_id),
	(SELECT json_build_object('id', j.id, 'name', j.name) FROM machines j WHERE j.id = m.jump_host_id),
	(SELECT count(*) FROM machines b WHERE b.jump_host_id = m.id AND b.archived_at IS NULL)`

func scanMachine(row pgx.CollectableRow) (Machine, error) {
	var m Machine
	err := row.Scan(&m.ID, &m.Name, &m.Address, &m.Port, &m.Username, &m.IdentityID, &m.Description, &m.Tags,
		&m.HostKey, &m.PresentedHostKey, &m.Status, &m.CheckedAt, &m.SudoProfile,
		&m.OSName, &m.OSVersion, &m.Kernel, &m.Arch, &m.CreatedAt,
		&m.SourceID, &m.SourceName, &m.SourceTags, &m.MissingSince, &m.Groups, &m.Baseline, &m.Hypervisor, &m.JumpHost, &m.JumpFor)
	return m, err
}

// setGroups replaces the groups a user chose; those set by a source stay.
func setGroups(ctx context.Context, tx pgx.Tx, machineID uuid.UUID, groupIDs []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `DELETE FROM machine_group_members WHERE machine_id = $1 AND NOT from_source`, machineID); err != nil {
		return err
	}
	for _, groupID := range groupIDs {
		_, err := tx.Exec(ctx, `
			INSERT INTO machine_group_members (machine_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, machineID, groupID)
		if err != nil {
			return mapConstraint(err)
		}
	}
	return nil
}

// setJumpHost names the machine to go through, or none. There is one hop at
// most: a jump host is reached directly, and no machine goes through a
// machine that has a jump host.
func setJumpHost(ctx context.Context, tx pgx.Tx, machineID uuid.UUID, jumpHostID *uuid.UUID) error {
	if jumpHostID != nil {
		if *jumpHostID == machineID {
			return ErrJumpChain
		}
		var chained bool
		err := tx.QueryRow(ctx, `
			SELECT jump_host_id IS NOT NULL FROM machines WHERE id = $1 AND archived_at IS NULL FOR SHARE`, *jumpHostID).Scan(&chained)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidReference
		}
		if err != nil {
			return err
		}
		var relays bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM machines WHERE jump_host_id = $1 AND archived_at IS NULL)`, machineID).Scan(&relays); err != nil {
			return err
		}
		if chained || relays {
			return ErrJumpChain
		}
	}
	_, err := tx.Exec(ctx, `UPDATE machines SET jump_host_id = $2 WHERE id = $1`, machineID, jumpHostID)
	return mapConstraint(err)
}

// CreateMachine registers a machine.
func (s *Store) CreateMachine(ctx context.Context, in MachineInput, event AuditEvent) (Machine, error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	var id uuid.UUID
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO machines (name, address, port, username, identity_id, description, tags)
			VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
			in.Name, in.Address, in.Port, in.Username, in.IdentityID, in.Description, in.Tags).Scan(&id)
		if err != nil {
			return mapConstraint(err)
		}
		if err := setJumpHost(ctx, tx, id, in.JumpHostID); err != nil {
			return err
		}
		event.Detail = map[string]string{"machine": id.String(), "address": in.Address}
		return setGroups(ctx, tx, id, in.GroupIDs)
	})
	if err != nil {
		return Machine{}, passthrough("create machine", err)
	}
	return s.Machine(ctx, id)
}

// UpdateMachine changes what a user sets on a machine.
func (s *Store) UpdateMachine(ctx context.Context, id uuid.UUID, in MachineInput, event AuditEvent) (Machine, error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var managed bool
		err := tx.QueryRow(ctx, `
			SELECT source_id IS NOT NULL AND (name <> $2 OR address <> $3) FROM machines
			WHERE id = $1 AND archived_at IS NULL FOR UPDATE`, id, in.Name, in.Address).Scan(&managed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if managed {
			return ErrManaged
		}
		tag, err := tx.Exec(ctx, `
			UPDATE machines SET name = $2, address = $3, port = $4, username = $5, identity_id = $6, description = $7, tags = $8
			WHERE id = $1 AND archived_at IS NULL`,
			id, in.Name, in.Address, in.Port, in.Username, in.IdentityID, in.Description, in.Tags)
		if err != nil {
			return mapConstraint(err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := setJumpHost(ctx, tx, id, in.JumpHostID); err != nil {
			return err
		}
		event.Detail = map[string]string{"machine": id.String(), "address": in.Address}
		return setGroups(ctx, tx, id, in.GroupIDs)
	})
	if err != nil {
		return Machine{}, passthrough("update machine", err)
	}
	return s.Machine(ctx, id)
}

// ArchiveMachine stops monitoring a machine and keeps its history.
func (s *Store) ArchiveMachine(ctx context.Context, id uuid.UUID, event AuditEvent) error {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var relays bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM machines WHERE jump_host_id = $1 AND archived_at IS NULL)`, id).Scan(&relays); err != nil {
			return err
		}
		if relays {
			return ErrInUse
		}
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE machines SET archived_at = now() WHERE id = $1 AND archived_at IS NULL RETURNING name`, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		event.Detail = map[string]string{"machine": id.String()}
		return err
	})
	if err != nil {
		return passthrough("archive machine", err)
	}
	return nil
}

// Machine returns a machine that is not archived.
func (s *Store) Machine(ctx context.Context, id uuid.UUID) (Machine, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+machineColumns+` FROM machines m WHERE m.id = $1 AND m.archived_at IS NULL`, id)
	if err != nil {
		return Machine{}, fmt.Errorf("read machine: %w", err)
	}
	m, err := pgx.CollectExactlyOneRow(rows, scanMachine)
	if errors.Is(err, pgx.ErrNoRows) {
		return Machine{}, ErrNotFound
	}
	if err != nil {
		return Machine{}, fmt.Errorf("read machine: %w", err)
	}
	return m, nil
}

// MachineFilter narrows a list of machines. Empty fields do not filter.
type MachineFilter struct {
	Query    string
	Tag      string
	GroupID  *uuid.UUID
	SourceID *uuid.UUID
}

// ListMachines returns the machines that are not archived, by name.
func (s *Store) ListMachines(ctx context.Context, filter MachineFilter) ([]Machine, error) {
	// The pattern is matched literally: LIKE wildcards typed by a user are escaped.
	pattern := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.ToLower(filter.Query)) + "%"
	rows, err := s.pool.Query(ctx, `
		SELECT `+machineColumns+` FROM machines m
		WHERE m.archived_at IS NULL
		  AND ($1 = '%%' OR lower(m.name) LIKE $1 OR lower(m.address) LIKE $1 OR lower(m.description) LIKE $1 OR lower(m.os_name) LIKE $1)
		  AND ($2 = '' OR $2 = ANY (m.tags) OR $2 = ANY (m.source_tags))
		  AND ($4::uuid IS NULL OR m.source_id = $4)
		  AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM machine_group_members gm WHERE gm.machine_id = m.id AND gm.group_id = $3))
		ORDER BY lower(m.name)`, pattern, filter.Tag, filter.GroupID, filter.SourceID)
	if err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	machines, err := pgx.CollectRows(rows, scanMachine)
	if err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	return machines, nil
}

// MachineAccess is what a probe needs to reach a machine.
type MachineAccess struct {
	Machine    Machine
	SealedKey  []byte
	IdentityID uuid.UUID
	// Jump is how to reach the jump host of the machine, if it has one.
	Jump *MachineAccess
	// Authority signs a certificate for the identity, when it is certified.
	Authority *SealedAuthority
}

// MachineAccess returns a machine with the sealed key of its identity.
func (s *Store) MachineAccess(ctx context.Context, id uuid.UUID) (MachineAccess, error) {
	m, err := s.Machine(ctx, id)
	if err != nil {
		return MachineAccess{}, err
	}
	access := MachineAccess{Machine: m, IdentityID: m.IdentityID}
	var certified bool
	if err := s.pool.QueryRow(ctx, `SELECT private_key, certified FROM ssh_identities WHERE id = $1`, m.IdentityID).Scan(&access.SealedKey, &certified); err != nil {
		return MachineAccess{}, fmt.Errorf("read identity key: %w", err)
	}
	if certified {
		authority := SealedAuthority{}
		err := s.pool.QueryRow(ctx, `SELECT id, private_key FROM ssh_authorities WHERE retired_at IS NULL`).Scan(&authority.ID, &authority.SealedKey)
		if errors.Is(err, pgx.ErrNoRows) {
			return MachineAccess{}, ErrNoAuthority
		}
		if err != nil {
			return MachineAccess{}, fmt.Errorf("read ssh authority: %w", err)
		}
		access.Authority = &authority
	}
	if m.JumpHost != nil {
		jump, err := s.MachineAccess(ctx, m.JumpHost.ID)
		if err != nil {
			return MachineAccess{}, fmt.Errorf("read jump host: %w", err)
		}
		if jump.Jump != nil {
			return MachineAccess{}, ErrJumpChain
		}
		access.Jump = &jump
	}
	return access, nil
}

// ProbeRecord is the outcome of a probe to store on a machine.
type ProbeRecord struct {
	Status           string
	PresentedHostKey string
	SudoProfile      string
	OSID             string
	OSName           string
	OSVersion        string
	Kernel           string
	Arch             string
}

// RecordProbe stores the outcome of a probe. Facts and the sudo profile are
// only replaced by a successful probe.
func (s *Store) RecordProbe(ctx context.Context, id uuid.UUID, rec ProbeRecord, event AuditEvent) (Machine, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE machines SET status = $2, checked_at = now(),
			       presented_host_key = coalesce(nullif($3, ''), presented_host_key),
			       sudo_profile = CASE WHEN $2 = 'ok' THEN $4 ELSE sudo_profile END,
			       os_name      = CASE WHEN $2 = 'ok' THEN $5 ELSE os_name END,
			       os_version   = CASE WHEN $2 = 'ok' THEN $6 ELSE os_version END,
			       kernel       = CASE WHEN $2 = 'ok' THEN $7 ELSE kernel END,
			       arch         = CASE WHEN $2 = 'ok' THEN $8 ELSE arch END,
			       os_id        = CASE WHEN $2 = 'ok' AND $9 <> '' THEN $9 ELSE os_id END
			WHERE id = $1 AND archived_at IS NULL RETURNING name`,
			id, rec.Status, rec.PresentedHostKey, rec.SudoProfile, rec.OSName, rec.OSVersion, rec.Kernel, rec.Arch, rec.OSID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		return err
	})
	if err != nil {
		return Machine{}, passthrough("record probe", err)
	}
	return s.Machine(ctx, id)
}

// TrustHostKey makes the presented host key the trusted one, provided it is
// still the key the caller looked at.
func (s *Store) TrustHostKey(ctx context.Context, id uuid.UUID, hostKey string, event AuditEvent) (Machine, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `
			UPDATE machines SET host_key = presented_host_key, status = 'unknown'
			WHERE id = $1 AND archived_at IS NULL AND presented_host_key = $2 RETURNING name`, id, hostKey).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Target = name
		return err
	})
	if err != nil {
		return Machine{}, passthrough("trust host key", err)
	}
	return s.Machine(ctx, id)
}

// SetHypervisor records which machine hosts a virtual machine, and under
// which domain name; a nil hypervisor forgets it.
func (s *Store) SetHypervisor(ctx context.Context, id uuid.UUID, hypervisorID *uuid.UUID, domain string, event AuditEvent) (Machine, error) {
	err := s.audited(ctx, &event, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			UPDATE machines SET hypervisor_id = $2, hypervisor_domain = $3 WHERE id = $1 AND archived_at IS NULL RETURNING name`,
			id, hypervisorID, domain).Scan(&event.Target)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		event.Detail = map[string]string{"machine": id.String(), "domain": domain}
		if hypervisorID != nil {
			event.Detail["hypervisor"] = hypervisorID.String()
		}
		return mapConstraint(err)
	})
	if err != nil {
		return Machine{}, passthrough("set hypervisor", err)
	}
	return s.Machine(ctx, id)
}
