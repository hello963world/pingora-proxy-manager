// ppm-test-site: single-file demo upstream for Pingora Proxy Manager.
// No web server, no dependencies — Go stdlib only, listens on :8080.
package main

import (
	_ "embed"
	"encoding/json"
	"log"
	"net/http"
	"strings"
)

//go:embed index.html
var indexHTML []byte

//go:embed iransans.woff2
var iransansFont []byte

func withCommonHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s host=%s", r.Method, r.URL.Path, r.Host)
		w.Header().Set("X-Test-Site", "ppm-demo")
		next(w, r)
	}
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func handleEcho(w http.ResponseWriter, r *http.Request) {
	headers := make(map[string]string, len(r.Header))
	for name, values := range r.Header {
		headers[name] = strings.Join(values, ", ")
	}
	out := map[string]any{
		"method":            r.Method,
		"path":              r.URL.Path,
		"host":              r.Host,
		"remote_addr":       r.RemoteAddr,
		"x_forwarded_for":   r.Header.Get("X-Forwarded-For"),
		"x_forwarded_proto": r.Header.Get("X-Forwarded-Proto"),
		"x_forwarded_host":  r.Header.Get("X-Forwarded-Host"),
		"headers":           headers,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func handleFont(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(iransansFont)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", withCommonHeaders(handleIndex))
	mux.HandleFunc("/fonts/iransans.woff2", withCommonHeaders(handleFont))
	mux.HandleFunc("/echo", withCommonHeaders(handleEcho))
	mux.HandleFunc("/health", withCommonHeaders(handleHealth))

	addr := ":8080"
	log.Printf("ppm-test-site listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
