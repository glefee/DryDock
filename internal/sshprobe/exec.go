package sshprobe

import (
	"bytes"
	"context"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

// The operations of the audit wrapper. The profile is the only argument that
// varies; callers validate it with scap.ValidID before it reaches a machine.
const (
	CmdAuditVersion  = "sudo -n " + AuditWrapper + " version"
	CmdAuditEvaluate = "sudo -n " + AuditWrapper + " evaluate "
	CmdAuditSoftware = "sudo -n " + AuditWrapper + " software"
)

// CmdRemediate is followed by "check" or "apply" and the SHA-256 of the
// playbook sent on standard input, in hexadecimal.
const CmdRemediate = "sudo -n " + RemediationWrapper + " "

// ExecError is a command that did not succeed on a machine.
type ExecError struct {
	// Status is StatusOK when the machine was reached and the command failed.
	Status Status
	// ExitCode is the exit status of the command, or -1 without one.
	ExitCode int
	// Stderr is the beginning of what the command wrote, cleaned.
	Stderr string
}

func (e *ExecError) Error() string {
	if e.Status != StatusOK {
		return "machine not reached: " + string(e.Status)
	}
	return "command failed on the machine"
}

// ErrOutputTooLarge reports a command that wrote more than the caller accepts.
var ErrOutputTooLarge = errors.New("the output of the command is too large")

// Exec runs command on a machine whose host key is trusted, feeds it stdin
// and returns its standard output, of at most limit bytes.
func Exec(ctx context.Context, target Target, command string, stdin io.Reader, limit int64) ([]byte, error) {
	if target.HostKey == nil {
		return nil, &ExecError{Status: StatusHostKeyUnverified, ExitCode: -1}
	}
	var presented string
	client, hangUp, err := dial(ctx, target, &presented)
	if err != nil {
		return nil, &ExecError{Status: classify(err), ExitCode: -1}
	}
	defer hangUp()

	session, err := client.NewSession()
	if err != nil {
		return nil, &ExecError{Status: StatusFailed, ExitCode: -1}
	}
	defer func() { _ = session.Close() }()
	session.Stdin = stdin
	var stderr bytes.Buffer
	session.Stderr = &capped{w: &stderr, left: 4096}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, &ExecError{Status: StatusFailed, ExitCode: -1}
	}
	if err := session.Start(command); err != nil {
		return nil, &ExecError{Status: StatusFailed, ExitCode: -1}
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if int64(len(out)) > limit {
		return nil, ErrOutputTooLarge
	}
	if err := session.Wait(); err != nil || readErr != nil {
		failure := &ExecError{Status: StatusOK, ExitCode: -1, Stderr: cleanText(stderr.String(), 500)}
		var exit *ssh.ExitError
		if errors.As(err, &exit) {
			failure.ExitCode = exit.ExitStatus()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, failure
	}
	return out, nil
}

// capped writes at most left bytes and discards the rest.
type capped struct {
	w    io.Writer
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	if keep := min(len(p), c.left); keep > 0 {
		c.left -= keep
		if _, err := c.w.Write(p[:keep]); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// cleanText keeps the printable characters of s, on one line.
func cleanText(s string, limit int) string {
	var b bytes.Buffer
	for _, r := range s {
		switch {
		case b.Len() >= limit:
			return b.String()
		case r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SnapshotWrapper is the script a hypervisor grants through sudo.
const SnapshotWrapper = "/usr/libexec/drydock/snapshot"

// The operations of the snapshot wrapper: "check DOMAIN" and
// "create DOMAIN NAME". Callers validate both arguments.
const (
	CmdSnapshotCheck  = "sudo -n " + SnapshotWrapper + " check "
	CmdSnapshotCreate = "sudo -n " + SnapshotWrapper + " create "
)
