package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRestrictedRequests(t *testing.T) {
	c := &client{}
	for _, v := range []struct{ path, host, origin, source string }{
		{"/api/action", addr, "http://example.invalid", "127.0.0.1:1"},
		{"/api/action", addr, "", "127.0.0.1:1"},
		{"/api/action", "example.invalid", "http://" + addr, "127.0.0.1:1"},
		{"/api/action?extra=1", addr, "http://" + addr, "127.0.0.1:1"},
		{"/api/other", addr, "http://" + addr, "127.0.0.1:1"},
		{"/api/action", addr, "http://" + addr, "192.0.2.1:1"},
	} {
		r := httptest.NewRequest("POST", "http://"+v.host+v.path, strings.NewReader("{}"))
		r.RemoteAddr = v.source
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Beam2PK", "1")
		r.Header.Set("Origin", v.origin)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(v, w.Code)
		}
	}
}

func TestReplyFraming(t *testing.T) {
	for op, cmd := range operations {
		if !strings.Contains(cmd, " -i --raw ") {
			t.Fatal("missing raw framing", op)
		}
	}
	big := fmt.Sprintf("{\"name\":\"%s\"}", strings.Repeat("Швеция", 1024))
	for _, tc := range []struct {
		name, wire, want string
		status           int
	}{
		{"short", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", "{}", 200},
		{"chunked", fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n2\r\n%s\r\n0\r\n\r\n", len(big)-2, big[:len(big)-2], big[len(big)-2:]), big, 200},
		{"failed action", fmt.Sprintf("HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(big), big), big, 400},
		{"truncated", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n", "", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			writeReply(w, []byte(tc.wire))
			if w.Code != tc.status || !json.Valid(w.Body.Bytes()) || tc.want != "" && w.Body.String() != tc.want {
				t.Fatal(w.Code, w.Body.Len())
			}
		})
	}
}
func TestCurlLargeProfileResponse(t *testing.T) {
	path, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("curl not installed")
	}
	payload := []byte(fmt.Sprintf("{\"profiles\":[\"%s\"]}", strings.Repeat("профиль", 512)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		w.Write(payload)
	}))
	defer srv.Close()
	args := strings.Fields(strings.ReplaceAll(curl, "'*'", "*"))[1:]
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	raw, e := exec.CommandContext(ctx, path, append(args, srv.URL)...).Output()
	if e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	writeReply(w, raw)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatal(w.Code, w.Body.Len())
	}
}
