// Package sshtest is a minimal SSH server for tests and local development.
// It answers the fixed commands of a Drydock probe like a Linux machine.
package sshtest

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"drydock/internal/scap"
)

// Machine is what the server pretends to be.
type Machine struct {
	User          string
	AuthorizedKey string
	// AnyKey accepts every public key for User; AuthorizedKey is then ignored.
	AnyKey    bool
	OSRelease string
	Kernel    string
	Arch      string
	// Sudo is "none", "audit" or "remediation".
	Sudo string
	// Commands overrides or adds answers: command line to output.
	Commands map[string]string
	// FailEvery makes one selected rule in FailEvery fail an evaluation.
	FailEvery int
	// Drift moves the failing rules by one at each evaluation.
	Drift bool
	// EvaluationDelay is how long an evaluation takes.
	EvaluationDelay time.Duration
	// Software is what the audit wrapper lists as software.
	Software string
	// Domains are the virtual machines the snapshot wrapper accepts.
	Domains []string
	// UserCA is an authority, in authorized_keys form, whose user
	// certificates for User are accepted, as TrustedUserCAKeys would.
	UserCA string
	// UserCAFile is read at each login in place of UserCA, so the
	// authority can be declared while the server runs.
	UserCAFile string
	// Forward makes the server a jump host: it relays a TCP connection to
	// a listed "host:port" to the address given for it, and refuses others.
	Forward map[string]string
}

// RockySoftware is the software listing of the Rocky machine.
const RockySoftware = "drydock-software 1\n" +
	"[os]\nid=rocky\nversion=9.8\n" +
	"[kernel]\n5.14.0-427.13.1.el9_4.x86_64\n" +
	"[reboot]\nyes\n[reboot packages]\nkernel-core\n" +
	"[restart services]\nnginx.service\nsshd.service\n" +
	"[packages rpm]\n" +
	"bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n" +
	"nginx\t1\t1.20.1\t14.el9_2.1\tx86_64\tnginx-1.20.1-14.el9_2.1.src.rpm\n" +
	"openssh-server\t0\t8.7p1\t45.el9\tx86_64\topenssh-8.7p1-45.el9.src.rpm\n" +
	"kernel-core\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tkernel-5.14.0-427.13.1.el9_4.src.rpm\n" +
	"kernel-core\t0\t5.14.0\t503.11.1.el9_5\tx86_64\tkernel-5.14.0-503.11.1.el9_5.src.rpm\n" +
	"openssl-libs\t1\t3.2.2\t6.el9_5.1\tx86_64\topenssl-3.2.2-6.el9_5.1.src.rpm\n" +
	"podman\t5\t5.4.0\t9.el9\tx86_64\tpodman-5.4.0-9.el9.src.rpm\n" +
	"postgresql-server\t0\t13.20\t1.el9_5\tx86_64\tpostgresql-13.20-1.el9_5.src.rpm\n" +
	"[services running]\nnginx.service\nsshd.service\nchronyd.service\n" +
	"[services enabled]\nnginx.service\nsshd.service\npostgresql.service\n" +
	"[engine podman]\n5.4.0\n" +
	"[containers podman]\n" +
	"4f1c2a9b7d3e\tgrafana\tdocker.io/grafana/grafana:11.3.0\trunning\n" +
	"9a8b7c6d5e4f\tbatch\tregistry.example.org/ops/batch:2.1\texited\n" +
	"[images podman]\n" +
	"sha256:" + grafanaImage + "\tdocker.io/grafana/grafana\t11.3.0\tsha256:aaaa\n" +
	"sha256:2222\tregistry.example.org/ops/batch\t2.1\tsha256:bbbb\n" +
	"[containers podman user appli]\n" +
	"7e6d5c4b3a29\tcache\tdocker.io/library/redis:7.4-alpine\trunning\n" +
	"[images podman user appli]\n" +
	"sha256:3333\tdocker.io/library/redis\t7.4-alpine\tsha256:cccc\n" +
	"[image-os podman sha256:" + grafanaImage + "]\nid=alpine\nversion=3.20.3\n" +
	"[image-packages podman sha256:" + grafanaImage + " apk]\n" +
	"busybox\t1.36.1-r29\tx86_64\tbusybox\n" +
	"libcrypto3\t3.3.2-r0\tx86_64\topenssl\n" +
	"musl\t1.2.5-r0\tx86_64\tmusl\n" +
	"[end]\n"

const grafanaImage = "9f2c1d7e4b6a8035c1e9d2f4a7b60c3e58d19f0a2b4c6e8d0f1a3b5c7d9e1f20"

// Rocky returns a machine that looks like Rocky Linux 9.
func Rocky(user, authorizedKey, sudo string) Machine {
	return Machine{
		User: user, AuthorizedKey: authorizedKey, Sudo: sudo,
		OSRelease: "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.8\"\nID=rocky\n",
		Kernel:    "5.14.0-611.el9_8.x86_64",
		Arch:      "x86_64",
		FailEvery: 3,
		Software:  RockySoftware,
	}
}

// Server is a running test server.
type Server struct {
	listener net.Listener
	config   *ssh.ServerConfig
	hostKey  ssh.Signer
	machine  Machine
	wg       sync.WaitGroup
	// evaluations counts the evaluations played, for Drift.
	evaluations atomic.Int64

	mu sync.Mutex
	// fixed holds the rules a remediation was applied for.
	fixed map[string]bool
	// snapshots holds "domain name" for each snapshot taken.
	snapshots []string
}

// Snapshots returns the snapshots taken, as "domain name".
func (s *Server) Snapshots() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.snapshots...)
}

// snapshot plays the snapshot wrapper of a hypervisor.
func (s *Server) snapshot(args string) (string, uint32) {
	parts := strings.Fields(args)
	if len(parts) < 2 {
		return "", 64
	}
	if !slices.Contains(s.machine.Domains, parts[1]) {
		return "", 77
	}
	switch {
	case parts[0] == "check" && len(parts) == 2:
		return "drydock-snapshot ok\n", 0
	case parts[0] == "create" && len(parts) == 3 && strings.HasPrefix(parts[2], "drydock-"):
		s.mu.Lock()
		s.snapshots = append(s.snapshots, parts[1]+" "+parts[2])
		s.mu.Unlock()
		return "drydock-snapshot created " + parts[2] + "\n", 0
	}
	return "", 64
}

// Start listens on address, for instance "127.0.0.1:0".
func Start(address string, machine Machine) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hostKey, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	var allowed ssh.PublicKey
	if !machine.AnyKey && machine.AuthorizedKey != "" {
		if allowed, _, _, _, err = ssh.ParseAuthorizedKey([]byte(machine.AuthorizedKey)); err != nil {
			return nil, fmt.Errorf("authorized key: %w", err)
		}
	}

	var userCA ssh.PublicKey
	if machine.UserCA != "" {
		if userCA, _, _, _, err = ssh.ParseAuthorizedKey([]byte(machine.UserCA)); err != nil {
			return nil, fmt.Errorf("user authority: %w", err)
		}
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			trusted := userCA
			if machine.UserCAFile != "" {
				trusted = readAuthority(machine.UserCAFile)
			}
			return trusted != nil && string(auth.Marshal()) == string(trusted.Marshal())
		},
	}
	config := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if _, ok := key.(*ssh.Certificate); ok {
				if conn.User() != machine.User {
					return nil, errors.New("access denied")
				}
				permissions, err := checker.Authenticate(conn, key)
				if err != nil {
					return nil, err
				}
				if permissions.Extensions == nil {
					permissions.Extensions = map[string]string{}
				}
				permissions.Extensions[certified] = ""
				return permissions, nil
			}
			if conn.User() == machine.User && (machine.AnyKey || allowed != nil && string(key.Marshal()) == string(allowed.Marshal())) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("access denied")
		},
	}
	config.AddHostKey(hostKey)

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", address)
	if err != nil {
		return nil, err
	}
	s := &Server{listener: listener, config: config, hostKey: hostKey, machine: machine, fixed: map[string]bool{}}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr returns the address the server listens on.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// HostKey returns the server's host key in authorized_keys form.
func (s *Server) HostKey() string {
	return string(ssh.MarshalAuthorizedKey(s.hostKey.PublicKey()))
}

// Close stops the server.
func (s *Server) Close() {
	_ = s.listener.Close()
	s.wg.Wait()
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

func (s *Server) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, s.config)
	if err != nil {
		return
	}
	defer func() { _ = sshConn.Close() }()
	go ssh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() == "direct-tcpip" {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.relay(newChannel, sshConn.Permissions)
			}()
			continue
		}
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "sessions only")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go s.session(channel, requests)
	}
}

func (s *Server) session(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = channel.Close() }()
	for req := range requests {
		if req.Type != "exec" || len(req.Payload) < 4 {
			_ = req.Reply(false, nil)
			continue
		}
		command := string(req.Payload[4:])
		_ = req.Reply(true, nil)
		var output string
		var status uint32
		if profile, ok := strings.CutPrefix(command, "sudo -n /usr/libexec/drydock/audit evaluate "); ok {
			output, status = s.evaluate(profile, channel)
		} else if args, ok := strings.CutPrefix(command, "sudo -n /usr/libexec/drydock/snapshot "); ok {
			output, status = s.snapshot(args)
		} else if args, ok := strings.CutPrefix(command, "sudo -n /usr/libexec/drydock/remediate "); ok && args != "version" {
			output, status = s.remediate(args, channel)
		} else {
			output, status = s.answer(command)
		}
		_, _ = channel.Write([]byte(output))
		exit := make([]byte, 4)
		binary.BigEndian.PutUint32(exit, status)
		_, _ = channel.SendRequest("exit-status", false, exit)
		return
	}
}

func (s *Server) answer(command string) (output string, status uint32) {
	if out, ok := s.machine.Commands[command]; ok {
		return out, 0
	}
	switch command {
	case "cat /etc/os-release":
		return s.machine.OSRelease, 0
	case "uname -r":
		return s.machine.Kernel + "\n", 0
	case "uname -m":
		return s.machine.Arch + "\n", 0
	case "sudo -n -l /usr/libexec/drydock/audit version":
		if s.machine.Sudo == "audit" || s.machine.Sudo == "remediation" {
			return "/usr/libexec/drydock/audit\n", 0
		}
	case "sudo -n /usr/libexec/drydock/audit version":
		if s.machine.Sudo == "audit" || s.machine.Sudo == "remediation" {
			return "drydock-audit 1\nOpenSCAP command line tool (oscap) 1.3.16\n", 0
		}
	case "sudo -n /usr/libexec/drydock/audit software":
		if (s.machine.Sudo == "audit" || s.machine.Sudo == "remediation") && s.machine.Software != "" {
			return s.machine.Software, 0
		}
	case "sudo -n -l /usr/libexec/drydock/remediate version":
		if s.machine.Sudo == "remediation" {
			return "/usr/libexec/drydock/remediate\n", 0
		}
	case "sudo -n /usr/libexec/drydock/remediate version":
		if s.machine.Sudo == "remediation" {
			return "drydock-remediate 1\nansible-playbook [core 2.14.18]\n", 0
		}
	}
	return "", 1
}

func (s *Server) isFixed(rule string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fixed[rule]
}

// remediate plays the remediation wrapper: it reads a gzipped playbook,
// checks its fingerprint and, when applying, remembers the rules it names.
// A playbook holding "drydock-test-fail" fails.
func (s *Server) remediate(args string, stdin io.Reader) (string, uint32) {
	mode, sum, _ := strings.Cut(args, " ")
	if s.machine.Sudo != "remediation" || (mode != "check" && mode != "apply") {
		return "", 64
	}
	unzipped, err := gzip.NewReader(stdin)
	if err != nil {
		return "", 65
	}
	playbook, err := io.ReadAll(io.LimitReader(unzipped, 8<<20))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(playbook)) != sum {
		return "", 65
	}
	var out strings.Builder
	out.WriteString("\nPLAY [Drydock remediation] *****\n\nTASK [Gathering Facts] *****\nok: [localhost]\n")
	failed := strings.Contains(string(playbook), "drydock-test-fail")
	changed := 0
	for line := range strings.SplitSeq(string(playbook), "\n") {
		rule, ok := strings.CutPrefix(strings.TrimSpace(line), "# Rule: ")
		if !ok {
			continue
		}
		changed++
		fmt.Fprintf(&out, "\nTASK [%s] *****\n", rule)
		if failed {
			out.WriteString("fatal: [localhost]: FAILED! => {\"msg\": \"<script>alert(1)</script>\"}\n")
			break
		}
		out.WriteString("changed: [localhost]\n")
		if mode == "apply" {
			s.mu.Lock()
			s.fixed[rule] = true
			s.mu.Unlock()
		}
	}
	status := 0
	if failed {
		status = 2
	}
	fmt.Fprintf(&out, "\nPLAY RECAP *****\nlocalhost : ok=%d changed=%d failed=%d\n\ndrydock-remediate: status %d\n", changed+1, changed, status/2, status)
	return out.String(), 0
}

// evaluate plays the audit wrapper: it reads a gzipped data stream and
// answers with gzipped XCCDF results for the profile.
func (s *Server) evaluate(profile string, stdin io.Reader) (string, uint32) {
	if s.machine.Sudo != "audit" && s.machine.Sudo != "remediation" {
		return "", 1
	}
	content, err := gzip.NewReader(stdin)
	if err != nil {
		return "", 65
	}
	benchmark, err := scap.ParseBenchmark(content)
	if err != nil {
		return "", 70
	}
	rules, ok := benchmark.Selected(profile)
	if !ok {
		return "", 70
	}
	time.Sleep(s.machine.EvaluationDelay)

	var out strings.Builder
	zip := gzip.NewWriter(&out)
	now := time.Now().UTC()
	failed := 0
	var results strings.Builder
	shift := 0
	if s.machine.Drift {
		shift = int(s.evaluations.Add(1) - 1)
	}
	for i, rule := range rules {
		result := "pass"
		if s.machine.FailEvery > 0 && (i+shift)%s.machine.FailEvery == 0 && !s.isFixed(rule.ID) {
			result = "fail"
			failed++
		}
		fmt.Fprintf(&results, `<rule-result idref="%s" severity="%s"><result>%s</result></rule-result>`, rule.ID, rule.Severity, result)
	}
	score := 100.0
	if len(rules) > 0 {
		score = 100 * float64(len(rules)-failed) / float64(len(rules))
	}
	_, _ = fmt.Fprintf(zip, `<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="%s"><TestResult id="xccdf_org.open-scap_testresult" start-time="%s" end-time="%s"><profile idref="%s"/>%s<score system="urn:xccdf:scoring:default" maximum="100.000000">%f</score></TestResult></Benchmark>`,
		benchmark.ID, now.Add(-time.Minute).Format(time.RFC3339), now.Format(time.RFC3339), profile, results.String(), score)
	_ = zip.Close()
	return out.String(), 0
}

// certified marks a connection authenticated by a certificate, whose
// extensions then say what it may do.
const certified = "x-drydock-test-certificate"

// relay plays the TCP forwarding of a jump host.
func (s *Server) relay(newChannel ssh.NewChannel, permissions *ssh.Permissions) {
	if permissions != nil {
		if _, cert := permissions.Extensions[certified]; cert {
			if _, ok := permissions.Extensions["permit-port-forwarding"]; !ok {
				_ = newChannel.Reject(ssh.Prohibited, "port forwarding not permitted")
				return
			}
		}
	}
	var request struct {
		Host       string
		Port       uint32
		OriginHost string
		OriginPort uint32
	}
	if err := ssh.Unmarshal(newChannel.ExtraData(), &request); err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "bad request")
		return
	}
	to, ok := s.machine.Forward[net.JoinHostPort(request.Host, fmt.Sprint(request.Port))]
	if !ok {
		_ = newChannel.Reject(ssh.Prohibited, "not permitted")
		return
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp", to)
	if err != nil {
		_ = newChannel.Reject(ssh.ConnectionFailed, "unreachable")
		return
	}
	channel, requests, err := newChannel.Accept()
	if err != nil {
		_ = conn.Close()
		return
	}
	go ssh.DiscardRequests(requests)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(channel, conn); _ = channel.CloseWrite(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, channel); done <- struct{}{} }()
	<-done
	_ = conn.Close()
	_ = channel.Close()
	<-done
}

func readAuthority(name string) ssh.PublicKey {
	data, err := os.ReadFile(name) // #nosec G304 -- test server, path given by the developer
	if err != nil {
		return nil
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	return key
}
