// Package mailtest runs a minimal SMTP server that keeps the messages it
// receives, for tests and local development. It speaks plain SMTP on the
// loopback interface only.
package mailtest

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"time"
)

// Message is a received message, decoded.
type Message struct {
	From    string    `json:"from"`
	To      []string  `json:"to"`
	Subject string    `json:"subject"`
	Body    string    `json:"body"`
	At      time.Time `json:"at"`
}

// Server is a running mail server.
type Server struct {
	listener net.Listener
	mu       sync.Mutex
	messages []Message
	wg       sync.WaitGroup
}

// Start listens on a loopback address, "127.0.0.1:0" for instance.
func Start(address string) (*Server, error) {
	host, _, err := net.SplitHostPort(address)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, errors.New("mailtest listens on the loopback interface only")
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", address)
	if err != nil {
		return nil, err
	}
	s := &Server{listener: listener}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Addr returns the address the server listens on.
func (s *Server) Addr() string { return s.listener.Addr().String() }

// Close stops the server.
func (s *Server) Close() {
	_ = s.listener.Close()
	s.wg.Wait()
}

// Messages returns the messages received so far.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.messages...)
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
			s.session(conn)
		}()
	}
}

func (s *Server) session(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(io.LimitReader(conn, 8<<20))
	reply := func(line string) { _, _ = fmt.Fprintf(conn, "%s\r\n", line) }
	reply("220 mailtest ready")
	var from string
	var to []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(command, "EHLO"), strings.HasPrefix(command, "HELO"):
			reply("250 mailtest")
		case strings.HasPrefix(command, "MAIL FROM:"):
			from = strings.Trim(strings.TrimSpace(line)[10:], "<> ")
			to = nil
			reply("250 ok")
		case strings.HasPrefix(command, "RCPT TO:"):
			to = append(to, strings.Trim(strings.TrimSpace(line)[8:], "<> "))
			reply("250 ok")
		case command == "DATA":
			reply("354 go on")
			var data strings.Builder
			for {
				part, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if part == ".\r\n" || part == ".\n" {
					break
				}
				data.WriteString(strings.TrimPrefix(part, "."))
			}
			s.keep(from, to, data.String())
			reply("250 kept")
		case command == "RSET", command == "NOOP":
			reply("250 ok")
		case command == "QUIT":
			reply("221 bye")
			return
		default:
			reply("502 not here")
		}
	}
}

func (s *Server) keep(from string, to []string, raw string) {
	m := Message{From: from, To: to, At: time.Now()}
	if parsed, err := mail.ReadMessage(strings.NewReader(raw)); err == nil {
		m.Subject, _ = new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
		body, _ := io.ReadAll(quotedprintable.NewReader(parsed.Body))
		m.Body = strings.ReplaceAll(string(body), "\r\n", "\n")
	}
	s.mu.Lock()
	s.messages = append(s.messages, m)
	s.mu.Unlock()
}
