package sshprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Status is the outcome of a probe.
type Status string

// The outcomes of a probe.
const (
	StatusOK                Status = "ok"
	StatusUnreachable       Status = "unreachable"
	StatusAuthFailed        Status = "auth_failed"
	StatusHostKeyUnverified Status = "host_key_unverified"
	StatusHostKeyMismatch   Status = "host_key_mismatch"
	StatusFailed            Status = "failed"
	// StatusJumpFailed: the jump host refused, or could not reach, the machine.
	StatusJumpFailed Status = "jump_failed"
)

// SudoProfile is what the Drydock account may do on a machine.
type SudoProfile string

// The sudo profiles, see the "SSH access and sudo" page of the documentation.
const (
	SudoNone        SudoProfile = "none"
	SudoAudit       SudoProfile = "audit"
	SudoRemediation SudoProfile = "remediation"
)

// Paths of the wrapper scripts each profile grants through sudo.
const (
	AuditWrapper       = "/usr/libexec/drydock/audit"
	RemediationWrapper = "/usr/libexec/drydock/remediate"
)

// The commands a probe runs. They are constants: nothing from the machine or
// from a user is ever interpolated into a command.
const (
	cmdOSRelease     = "cat /etc/os-release"
	cmdKernel        = "uname -r"
	cmdArch          = "uname -m"
	cmdSudoAudit     = "sudo -n -l " + AuditWrapper + " version"
	cmdSudoRemediate = "sudo -n -l " + RemediationWrapper + " version"
)

const (
	dialTimeout    = 10 * time.Second
	maxOutputBytes = 64 << 10
	maxFactLength  = 120
)

// Target describes the machine to probe.
type Target struct {
	Address string
	User    string
	Signer  ssh.Signer
	// HostKey is the key the machine must present. When nil, the probe stops
	// after the key exchange and reports the key it saw.
	HostKey ssh.PublicKey
	// Jump is the machine to go through, if any. Its host key must be
	// trusted, and it has no jump host of its own.
	Jump *Target
}

// Facts are basic properties of a machine. They come from the machine and
// must be treated as untrusted text.
type Facts struct {
	// OSID is ID of /etc/os-release, "rocky".
	OSID      string
	OSName    string
	OSVersion string
	Kernel    string
	Arch      string
}

// Result is what a probe found.
type Result struct {
	Status Status
	// PresentedHostKey is the key the machine showed, in authorized_keys form.
	PresentedHostKey string
	Sudo             SudoProfile
	Facts            Facts
}

var (
	errHostKeyUnverified = errors.New("host key not verified")
	errHostKeyMismatch   = errors.New("host key mismatch")
	errJump              = errors.New("jump host")
)

// Probe connects to the target and reports what it finds. It never returns
// an error: every failure is a Status.
func Probe(ctx context.Context, target Target) Result {
	result := Result{Sudo: SudoNone}
	client, hangUp, err := dial(ctx, target, &result.PresentedHostKey)
	if err != nil {
		result.Status = classify(err)
		return result
	}
	defer hangUp()

	osRelease, err := run(client, cmdOSRelease)
	if err != nil {
		result.Status = StatusFailed
		return result
	}
	result.Facts.OSName, result.Facts.OSVersion, result.Facts.OSID = parseOSRelease(osRelease)
	if out, err := run(client, cmdKernel); err == nil {
		result.Facts.Kernel = clean(out)
	}
	if out, err := run(client, cmdArch); err == nil {
		result.Facts.Arch = clean(out)
	}

	if _, err := run(client, cmdSudoAudit); err == nil {
		result.Sudo = SudoAudit
		if _, err := run(client, cmdSudoRemediate); err == nil {
			result.Sudo = SudoRemediation
		}
	}
	result.Status = StatusOK
	return result
}

// dial opens an SSH connection that is closed when ctx is done. presented
// receives the host key the machine showed, even when it is refused.
func dial(ctx context.Context, target Target, presented *string) (*ssh.Client, func(), error) {
	config := &ssh.ClientConfig{
		User:    target.User,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(target.Signer)},
		Timeout: dialTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			*presented = formatAuthorizedKey(key, "")
			if target.HostKey == nil {
				return errHostKeyUnverified
			}
			if !bytes.Equal(key.Marshal(), target.HostKey.Marshal()) {
				return errHostKeyMismatch
			}
			return nil
		},
		HostKeyAlgorithms: hostKeyAlgorithms(target.HostKey),
	}
	conn, closeJump, err := connect(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, target.Address, config)
	if err != nil {
		stop()
		_ = conn.Close()
		closeJump()
		return nil, nil, err
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	return client, func() {
		stop()
		_ = client.Close()
		closeJump()
	}, nil
}

// connect opens the TCP stream to the machine, directly or through its jump
// host, which only relays it: no command runs there.
func connect(ctx context.Context, target Target) (net.Conn, func(), error) {
	if target.Jump == nil {
		dialer := net.Dialer{Timeout: dialTimeout}
		conn, err := dialer.DialContext(ctx, "tcp", target.Address)
		return conn, func() {}, err
	}
	jump := *target.Jump
	if jump.Jump != nil || jump.HostKey == nil {
		return nil, nil, fmt.Errorf("%w: one trusted jump host only", errJump)
	}
	var presented string
	client, hangUp, err := dial(ctx, jump, &presented)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errJump, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := client.DialContext(dialCtx, "tcp", target.Address)
	if err != nil {
		hangUp()
		return nil, nil, fmt.Errorf("%w: %w", errJump, err)
	}
	return conn, hangUp, nil
}

// hostKeyAlgorithms asks for the type of the trusted key, so that a machine
// with several host keys always presents the one that was verified. Without
// a trusted key, Ed25519 comes first: it is the one administrators check.
func hostKeyAlgorithms(trusted ssh.PublicKey) []string {
	if trusted == nil {
		return []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
		}
	}
	if trusted.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{trusted.Type()}
}

func classify(err error) Status {
	switch {
	case errors.Is(err, errJump):
		return StatusJumpFailed
	case errors.Is(err, errHostKeyUnverified):
		return StatusHostKeyUnverified
	case errors.Is(err, errHostKeyMismatch):
		return StatusHostKeyMismatch
	case strings.Contains(err.Error(), "unable to authenticate"):
		return StatusAuthFailed
	default:
		return StatusUnreachable
	}
}

// run executes a command and returns at most maxOutputBytes of its output.
// A non-zero exit status is an error.
func run(client *ssh.Client, command string) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()
	stdout, err := session.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := session.Start(command); err != nil {
		return "", err
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, maxOutputBytes))
	_, _ = io.Copy(io.Discard, stdout)
	if err := session.Wait(); err != nil {
		return "", err
	}
	return string(out), readErr
}

func parseOSRelease(content string) (name, version, id string) {
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, `"'`)
		switch key {
		case "NAME":
			name = clean(value)
		case "VERSION_ID":
			version = clean(value)
		case "ID":
			// The identifier names a feed and a product: only a plain word is kept.
			if candidate := strings.ToLower(clean(value)); osIDRE.MatchString(candidate) {
				id = candidate
			}
		}
	}
	return name, version, id
}

var osIDRE = regexp.MustCompile(`^[a-z0-9._-]{1,40}$`)

// clean keeps the first line of s, without control characters, truncated.
func clean(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxFactLength {
		s = s[:maxFactLength]
	}
	return s
}
