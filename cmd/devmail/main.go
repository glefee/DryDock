// Command devmail receives the mail Drydock sends, for tests and local
// development, and shows it as JSON. Loopback only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"drydock/internal/notify/mailtest"
)

func main() {
	smtp := flag.String("smtp", "127.0.0.1:8450", "loopback address of the mail server")
	listen := flag.String("listen", "127.0.0.1:8451", "loopback address of the page listing the messages")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		fmt.Fprintf(os.Stderr, "devmail: refusing to listen on %s: loopback only\n", *listen)
		os.Exit(1)
	}
	server, err := mailtest.Start(*smtp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "devmail:", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /messages", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(server.Messages())
	})
	fmt.Fprintf(os.Stderr, "devmail: mail on %s, messages on http://%s/messages\n", server.Addr(), *listen)
	page := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := page.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "devmail:", err)
		os.Exit(1)
	}
}
