// Command devfeeds serves frozen copies of the vulnerability feeds, for
// tests and local development. Loopback only.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"drydock/internal/vulnfeed/feedtest"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8447", "loopback address to listen on")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		fmt.Fprintf(os.Stderr, "devfeeds: refusing to listen on %s: loopback only\n", *listen)
		os.Exit(1)
	}
	server := &http.Server{Addr: *listen, Handler: feedtest.Handler(), ReadHeaderTimeout: 5 * time.Second}
	fmt.Fprintf(os.Stderr, "devfeeds: frozen vulnerability feeds on http://%s\n", *listen)
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "devfeeds:", err)
		os.Exit(1)
	}
}
