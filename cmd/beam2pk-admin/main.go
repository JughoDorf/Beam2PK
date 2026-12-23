// Local management UI with four fixed, non-interactive SSH commands.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"beam2pk/internal/web"
)

const addr = "127.0.0.1:18088"

// http.ReadResponse handles Transfer-Encoding. Without --raw curl
// removes the chunk frames while retaining the chunked header.
const curl = "/opt/bin/curl -q -sS -i --raw --noproxy '*' --max-time 100 --max-filesize 5242880 "
const post = "-H 'Expect:' -H 'Content-Type: application/json' -H 'X-Beam2PK: 1' --data-binary @- "
const api = "http://127.0.0.1:8088/api/"

var operations = map[string]string{
	"GET /api/state":       curl + api + "state",
	"GET /api/diagnostics": curl + api + "diagnostics",
	"POST /api/action":     curl + post + api + "action",
	"POST /api/trial-stop": curl + post + api + "trial-stop",
}

type client struct {
	host, config string
	slots        chan struct{}
}

func offline(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadGateway)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}
func (c *client) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	remote, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !net.ParseIP(remote).IsLoopback() || r.Host != addr || r.URL.RawQuery != "" && r.URL.Path != "/" || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+addr {
		http.Error(w, "Local only", 403)
		return
	}
	cmd, ok := operations[r.Method+" "+r.URL.Path]
	if !ok {
		if r.Method == http.MethodGet {
			web.ServeStatic(w, r)
			return
		}
		http.Error(w, "Invalid operation", 403)
		return
	}
	var body []byte
	if r.Method == "POST" {
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Beam2PK") != "1" || r.Header.Get("Origin") != "http://"+addr {
			http.Error(w, "Local only", 403)
			return
		}
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20+16384))
		if err != nil || !json.Valid(body) {
			http.Error(w, "Invalid JSON", 400)
			return
		}
	}
	if r.URL.Path != "/api/trial-stop" {
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		default:
			offline(w, "Клиент занят. Дождитесь окончания операции.")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 105*time.Second)
	defer cancel()
	// No user data in the remote command, command line or history.
	proc := exec.CommandContext(ctx, "ssh", "-T", "-F", c.config, "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=6", c.host, cmd)
	hide(proc)
	proc.Stdin = bytes.NewReader(body)
	raw, err := proc.Output()
	if err != nil {
		offline(w, "Не удалось получить ответ через SSH. Проверьте подключение и запуск Beam2PK на Keenetic.")
		return
	}
	writeReply(w, raw)
}

func writeReply(w http.ResponseWriter, raw []byte) {
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		offline(w, "Не удалось разобрать HTTP-ответ роутера. Обновите страницу для проверки состояния.")
		return
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (5<<20)+1))
	if err != nil || len(data) > 5<<20 || !json.Valid(data) || resp.StatusCode < 200 || resp.StatusCode >= 600 {
		offline(w, "Ответ роутера повреждён или слишком велик. Обновите страницу для проверки состояния.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	w.Write(data)
}
func main() {
	home, e := os.UserHomeDir()
	if e != nil {
		log.Fatal("No home directory")
	}
	host := flag.String("host", "", "SSH alias")
	config := flag.String("ssh-config", filepath.Join(home, ".ssh", "config"), "OpenSSH config")
	flag.Parse()
	if !regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$").MatchString(*host) {
		log.Fatal("Invalid SSH alias")
	}
	c := &client{*host, *config, make(chan struct{}, 3)}
	srv := http.Server{Addr: addr, Handler: c, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 115 * time.Second, IdleTimeout: 30 * time.Second}
	log.Print("Beam2PK · http://" + addr)
	log.Fatal(srv.ListenAndServe())
}
