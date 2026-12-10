// Command devssh runs a fake SSH machine for local development and tests.
// It accepts any key for its user, or only certificates from an authority. Loopback only.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"drydock/internal/sshtest"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8422", "loopback addresses to listen on, separated by commas")
	user := flag.String("user", "drydock", "account that may log in")
	sudo := flag.String("sudo", "audit", "sudo profile to simulate: none, audit or remediation")
	drift := flag.Bool("drift", false, "move the failing rules at each evaluation")
	domains := flag.String("domains", "", "virtual machines the snapshot wrapper accepts, separated by commas")
	forward := flag.String("forward", "", "act as a jump host: name:port=loopback:port pairs it relays, separated by commas")
	userCA := flag.String("user-ca-file", "", "file holding an SSH user authority; its certificates are then required")
	flag.Parse()

	relays := map[string]string{}
	for _, pair := range strings.Split(*forward, ",") {
		if pair == "" {
			continue
		}
		name, to, ok := strings.Cut(pair, "=")
		host, _, err := net.SplitHostPort(to)
		if ip := net.ParseIP(host); !ok || err != nil || ip == nil || !ip.IsLoopback() {
			fmt.Fprintf(os.Stderr, "devssh: refusing to relay %s: loopback only\n", pair)
			os.Exit(1)
		}
		relays[name] = to
	}

	var servers []*sshtest.Server
	for _, address := range strings.Split(*listen, ",") {
		host, _, err := net.SplitHostPort(address)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			fmt.Fprintf(os.Stderr, "devssh: refusing to listen on %s: loopback only\n", address)
			os.Exit(1)
		}
		machine := sshtest.Rocky(*user, "", *sudo)
		machine.AnyKey = *userCA == ""
		machine.UserCAFile = *userCA
		machine.Drift = *drift
		if *domains != "" {
			machine.Domains = strings.Split(*domains, ",")
		}
		machine.Forward = relays
		server, err := sshtest.Start(address, machine)
		if err != nil {
			fmt.Fprintln(os.Stderr, "devssh:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "devssh: fake machine on %s, user %s, sudo %s\n", server.Addr(), *user, *sudo)
		servers = append(servers, server)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	for _, server := range servers {
		server.Close()
	}
}
