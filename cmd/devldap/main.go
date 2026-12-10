// Command devldap runs a small LDAPS directory for tests and local
// development, and serves the certificate of its authority over HTTP so that
// it can be pasted into Drydock. Loopback only; the passwords are fixed.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"drydock/internal/directory/ldaptest"
)

const (
	base   = "dc=drydock,dc=test"
	people = "ou=people," + base
	groups = "ou=groups," + base
)

func person(uid, name, mail, password string, memberOf ...string) ldaptest.Entry {
	return ldaptest.Entry{DN: "uid=" + uid + "," + people, Password: password, Attrs: map[string][]string{
		"objectClass": {"inetOrgPerson"}, "uid": {uid}, "cn": {name}, "mail": {mail}, "memberOf": memberOf,
	}}
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8636", "loopback address of the LDAPS directory")
	page := flag.String("ca-listen", "127.0.0.1:8637", "loopback address serving /ca.pem")
	flag.Parse()
	host, _, err := net.SplitHostPort(*page)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		fmt.Fprintf(os.Stderr, "devldap: refusing to listen on %s: loopback only\n", *page)
		os.Exit(1)
	}
	config, ca, err := ldaptest.Certificate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "devldap:", err)
		os.Exit(1)
	}
	admins, ops := "cn=drydock-admins,"+groups, "cn=exploitation,"+groups
	server, err := ldaptest.Start(*listen, ldaptest.LDAPS, config, []ldaptest.Entry{
		{DN: "uid=svc-drydock,ou=services," + base, Password: "devldap-service"}, //nolint:gosec // G101: a development directory on the loopback interface
		person("o.petit", "Oscar Petit", "oscar.petit@drydock.test", "devldap-oscar", admins, ops),
		person("l.moreau", "Léa Moreau", "lea.moreau@drydock.test", "devldap-lea", ops),
		person("c.durand", "Camille Durand", "camille.durand@drydock.test", "devldap-camille"),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "devldap:", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ca.pem", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(ca))
	})
	fmt.Fprintf(os.Stderr, "devldap: ldaps://%s, authority on http://%s/ca.pem\n", server.Addr(), *page)
	srv := &http.Server{Addr: *page, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "devldap:", err)
		os.Exit(1)
	}
}
