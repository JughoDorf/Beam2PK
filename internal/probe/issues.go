package probe

import (
	"bytes"
	"strconv"
	"strings"
)

// Only short-lived batch probes enable warning output. Keep bounded fragments
// until the next newline and retain only known failure codes. Never expose raw
// core messages, which can include addresses and temporary proxy credentials.
type issues struct {
	pending []byte
	codes   []string
	discard bool
}

func (w *issues) Write(data []byte) (int, error) {
	total := len(data)
	for len(data) > 0 {
		part, rest, end := bytes.Cut(data, []byte{'\n'})
		if len(part)+len(w.pending) > 4096 {
			w.discard = true
		}
		if !w.discard {
			w.pending = append(w.pending, part...)
		}
		if end {
			if !w.discard {
				w.parse(string(w.pending))
			}
			w.pending = w.pending[:0]
			w.discard = false
		}
		data = rest
	}
	return total, nil
}

func (w *issues) parse(line string) {
	_, tail, ok := strings.Cut(line, "[TCP] dial node-")
	if !ok {
		return
	}
	slot, rest, ok := strings.Cut(tail, " ")
	i, e := strconv.Atoi(slot)
	if !ok || e != nil || i < 0 || i >= len(w.codes) {
		return
	}
	_, msg, ok := strings.Cut(strings.ToLower(rest), "error:")
	if !ok {
		return
	}
	has := func(what string) bool { return strings.Contains(msg, what) }
	switch {
	case has("x509:"), has("certificate"):
		w.codes[i] = "certificate"
	case has("refused"):
		w.codes[i] = "refused"
	case has("timeout"), has("deadline exceeded"):
		switch {
		case has("dial tcp"), has("connectex"), has("connect:"):
			w.codes[i] = "tcpTimeout"
		case has("read tcp"), has("handshake"):
			w.codes[i] = "handshakeTimeout"
		default:
			w.codes[i] = Timeout
		}
	case has("reality"):
		w.codes[i] = "reality"
	case has("tls:"), has("handshake"):
		w.codes[i] = "handshake"
	case has("reset by peer"), has("forcibly closed"), has("eof"):
		w.codes[i] = "closed"
	default:
		w.codes[i] = "dial"
	}
}
