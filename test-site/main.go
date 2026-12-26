// ppm-test-site: single-file demo upstream for Pingora Proxy Manager.
// No web server, no dependencies — Go stdlib only, listens on :8080.
package main

import (
	"bufio"
	"crypto/sha1"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed index.html
var indexHTML []byte

// Full IRANSans weight set (Light/Regular/Medium/Bold), same files
// the panel bundles. Embedded so the page has zero external requests.
//
//go:embed fonts/*.woff2
var fontFS embed.FS

func withCommonHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s host=%s", r.Method, r.URL.Path, r.Host)
		w.Header().Set("X-Test-Site", "ppm-demo")
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, out map[string]any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(out)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// The page itself must never be served stale (font preloads and
	// markup change together); the font files are immutable instead.
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(indexHTML)
}

// Credential-bearing headers are never echoed back: the echo endpoint
// exists to verify proxy header handling, not to reflect secrets into
// responses (and any log that captures them).
var redactedHeaders = map[string]bool{
	"Authorization":       true,
	"Proxy-Authorization": true,
	"Cookie":              true,
	"X-Api-Key":           true,
}

func handleEcho(w http.ResponseWriter, r *http.Request) {
	headers := make(map[string]string, len(r.Header))
	for name, values := range r.Header {
		if redactedHeaders[http.CanonicalHeaderKey(name)] {
			headers[name] = "[redacted]"
			continue
		}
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
	name := strings.TrimPrefix(r.URL.Path, "/fonts/")
	if name == "iransans.woff2" { // legacy single-weight URL
		name = "IRANSans-Regular.woff2"
	}
	// Whitelist: only the four embedded weights, no path traversal.
	switch name {
	case "IRANSans-Light.woff2", "IRANSans-Regular.woff2",
		"IRANSans-Medium.woff2", "IRANSans-Bold.woff2":
	default:
		http.NotFound(w, r)
		return
	}
	data, err := fontFS.ReadFile("fonts/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "font/woff2")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(data)
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
}

// --- test endpoints -------------------------------------------------------

func pathInt(r *http.Request, prefix string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, prefix))
	return n, err == nil
}

// /status/<code> — respond with exactly that HTTP status (100–599).
// Bodyless codes (204, 304) get headers only, as HTTP requires; 1xx
// codes are informational in Go's net/http and cannot be final.
func handleStatus(w http.ResponseWriter, r *http.Request) {
	code, ok := pathInt(r, "/status/")
	if !ok || code < 100 || code > 599 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "usage: /status/<code> with code between 100 and 599",
		})
		return
	}
	if code == http.StatusNoContent || code == http.StatusNotModified {
		w.Header().Set("X-Test-Site", "ppm-demo")
		w.WriteHeader(code)
		return
	}
	writeJSON(w, code, map[string]any{
		"status":      code,
		"status_text": http.StatusText(code),
		"path":        r.URL.Path,
	})
}

// /redirect/<n> — n chained 302 redirects ending at /health (n ≤ 10).
func handleRedirect(w http.ResponseWriter, r *http.Request) {
	n, ok := pathInt(r, "/redirect/")
	if !ok || n < 0 || n > 10 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "usage: /redirect/<n> with n between 0 and 10",
		})
		return
	}
	if n == 0 {
		http.Redirect(w, r, "/health", http.StatusFound)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/redirect/%d", n-1), http.StatusFound)
}

// /delay/<ms> — wait ms (≤ 10000), then report the measured delay.
func handleDelay(w http.ResponseWriter, r *http.Request) {
	ms, ok := pathInt(r, "/delay/")
	if !ok || ms < 0 || ms > 10000 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "usage: /delay/<ms> with ms between 0 and 10000",
		})
		return
	}
	start := time.Now()
	time.Sleep(time.Duration(ms) * time.Millisecond)
	writeJSON(w, http.StatusOK, map[string]any{
		"requested_ms": ms,
		"measured_ms":  time.Since(start).Milliseconds(),
	})
}

// /bytes/<n> — n bytes of deterministic content (≤ 5 MiB) for
// throughput and compression checks. The pattern is a repeating
// 256-byte ramp, so responses are byte-identical across requests.
func handleBytes(w http.ResponseWriter, r *http.Request) {
	n, ok := pathInt(r, "/bytes/")
	if !ok || n < 0 || n > 5*1024*1024 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "usage: /bytes/<n> with n between 0 and 5242880",
		})
		return
	}
	chunk := make([]byte, 8192)
	for i := range chunk {
		chunk[i] = byte(i % 256)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(n))
	for n > 0 {
		m := min(n, len(chunk))
		if _, err := w.Write(chunk[:m]); err != nil {
			return
		}
		n -= m
	}
}

// /cookies — echo the cookies the client sent and set an incrementing
// counter cookie, so cookie pass-through (and Set-Cookie rewriting by
// the proxy) can be observed across requests.
func handleCookies(w http.ResponseWriter, r *http.Request) {
	received := map[string]string{}
	for _, c := range r.Cookies() {
		// Only this site's own counter cookies are echoed in clear;
		// anything else (session cookies etc.) is redacted.
		if c.Name == "ppm_test_count" || c.Name == "ppm_test_site" {
			received[c.Name] = c.Value
		} else {
			received[c.Name] = "[redacted]"
		}
	}
	count := 0
	if v, err := strconv.Atoi(received["ppm_test_count"]); err == nil {
		count = v
	}
	count++
	http.SetCookie(w, &http.Cookie{
		Name:     "ppm_test_count",
		Value:    strconv.Itoa(count),
		Path:     "/",
		MaxAge:   86400,
		SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "ppm_test_site",
		Value:    "pingora",
		Path:     "/",
		MaxAge:   86400,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"received": received,
		"set": map[string]string{
			"ppm_test_count": strconv.Itoa(count),
			"ppm_test_site":  "pingora",
		},
	})
}

// /ws — minimal RFC 6455 echo server, stdlib only: handshake, masked
// client frames, fragmentation reassembly, ping→pong, close. Enough
// to prove the proxy's WebSocket upgrade path end to end.
func handleWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "websocket upgrade required",
		})
		return
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "missing Sec-WebSocket-Key",
		})
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "hijacking not supported",
		})
		return
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	fmt.Fprintf(buf, "HTTP/1.1 101 Switching Protocols\r\n"+
		"Upgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\nX-Test-Site: ppm-demo\r\n\r\n", accept)
	if err := buf.Flush(); err != nil {
		return
	}
	wsEchoLoop(conn, buf.Reader)
}

// maxWSMessage caps a reassembled fragmented message at the same
// 1 MiB as a single frame, so fragmentation cannot bypass the frame
// size limit and grow memory without bound.
const maxWSMessage = 1 << 20

func wsEchoLoop(conn net.Conn, rd *bufio.Reader) {
	var frag []byte
	var fragOp byte
	for {
		// Idle connections are dropped instead of held forever.
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		op, payload, fin, err := wsReadFrame(rd)
		if err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		switch op {
		case 0x8: // close
			_ = wsWriteFrame(conn, 0x8, payload)
			return
		case 0x9: // ping → pong
			if wsWriteFrame(conn, 0xA, payload) != nil {
				return
			}
		case 0xA: // pong: ignore
		case 0x0: // continuation
			if frag == nil {
				return // continuation without a fragmented start
			}
			if len(frag)+len(payload) > maxWSMessage {
				return // reassembled message over the cap
			}
			frag = append(frag, payload...)
			if fin {
				if wsWriteFrame(conn, fragOp, frag) != nil {
					return
				}
				frag = nil
			}
		case 0x1, 0x2: // text / binary
			if frag != nil {
				return // new message while a fragmented one is open
			}
			if fin {
				if wsWriteFrame(conn, op, payload) != nil {
					return
				}
			} else {
				fragOp, frag = op, append([]byte{}, payload...)
			}
		default:
			return // reserved opcode
		}
	}
}

func wsReadFrame(rd *bufio.Reader) (op byte, payload []byte, fin bool, err error) {
	head := make([]byte, 2)
	if _, err = io.ReadFull(rd, head); err != nil {
		return
	}
	fin = head[0]&0x80 != 0
	op = head[0] & 0x0F
	masked := head[1]&0x80 != 0
	length := uint64(head[1] & 0x7F)
	switch length {
	case 126:
		ext := make([]byte, 2)
		if _, err = io.ReadFull(rd, ext); err != nil {
			return
		}
		length = uint64(binary.BigEndian.Uint16(ext))
	case 127:
		ext := make([]byte, 8)
		if _, err = io.ReadFull(rd, ext); err != nil {
			return
		}
		length = binary.BigEndian.Uint64(ext)
	}
	if length > maxWSMessage {
		err = fmt.Errorf("frame too large: %d", length)
		return
	}
	// RFC 6455: client frames must be masked, and control frames
	// (close/ping/pong) carry at most 125 bytes and are never
	// fragmented.
	if !masked {
		err = fmt.Errorf("unmasked client frame")
		return
	}
	if op >= 0x8 && (length > 125 || !fin) {
		err = fmt.Errorf("invalid control frame")
		return
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(rd, mask[:]); err != nil {
			return
		}
	}
	payload = make([]byte, length)
	if _, err = io.ReadFull(rd, payload); err != nil {
		return
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return
}

func wsWriteFrame(conn net.Conn, op byte, payload []byte) error {
	head := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		head = append(head, byte(n))
	case n <= 0xFFFF:
		head = append(head, 126, byte(n>>8), byte(n))
	default:
		head = append(head, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		head = append(head, ext[:]...)
	}
	if _, err := conn.Write(head); err != nil {
		return err
	}
	_, err := conn.Write(payload)
	return err
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", withCommonHeaders(handleIndex))
	mux.HandleFunc("/fonts/", withCommonHeaders(handleFont))
	mux.HandleFunc("/echo", withCommonHeaders(handleEcho))
	mux.HandleFunc("/health", withCommonHeaders(handleHealth))
	mux.HandleFunc("/status/", withCommonHeaders(handleStatus))
	mux.HandleFunc("/redirect/", withCommonHeaders(handleRedirect))
	mux.HandleFunc("/delay/", withCommonHeaders(handleDelay))
	mux.HandleFunc("/bytes/", withCommonHeaders(handleBytes))
	mux.HandleFunc("/cookies", withCommonHeaders(handleCookies))
	mux.HandleFunc("/ws", withCommonHeaders(handleWS))

	addr := ":8080"
	// Explicit timeouts: slow-loris header trickle, stalled bodies and
	// idle keep-alives must not pin connections forever. WriteTimeout
	// stays above the /delay cap (10s) and /bytes transfer time.
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	log.Printf("ppm-test-site listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
