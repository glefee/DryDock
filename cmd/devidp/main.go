// Command devidp runs the development identity provider. Loopback only.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"drydock/internal/devidp"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "devidp:", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8445", "loopback address to listen on")
	clientID := flag.String("client-id", "drydock-dev", "client identifier Drydock uses")
	redirect := flag.String("redirect", "http://127.0.0.1:8443/auth/callback", "Drydock callback address")
	flag.Parse()

	secret := os.Getenv("DEVIDP_CLIENT_SECRET")
	if secret == "" {
		return errors.New("DEVIDP_CLIENT_SECRET is not set")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %s: this provider asks for no password and must stay on the loopback interface", *listen)
	}

	provider, err := devidp.New(devidp.Config{
		Issuer: "http://" + *listen, ClientID: *clientID, ClientSecret: secret, RedirectURL: *redirect,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "devidp: development identity provider on http://%s, no password asked\n", *listen)
	srv := &http.Server{Addr: *listen, Handler: provider.Handler(), ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}
