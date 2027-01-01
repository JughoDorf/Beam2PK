package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"strconv"
)

// Port reservations end before exec. Check the actual UDP sockets in the
// child namespace and their ownership before sending to either local port.
// Bound both scans and keep only the two socket identifiers for this call.
func (s *localSession) ownsRelays(ctx context.Context) bool {
	if !s.UDPAvailable() || s.pid <= 0 {
		return false
	}
	dir := "/proc/" + strconv.Itoa(s.pid)
	f, err := os.Open(dir + "/net/udp")
	if err != nil {
		return false
	}
	defer f.Close()
	reader := &io.LimitedReader{R: f, N: 384 << 10}
	scan := bufio.NewScanner(reader)
	scan.Buffer(make([]byte, 2048), 2048)
	var ids [len(udpSites)]string
	loopback := uint64(binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}))
	for scan.Scan() {
		if ctx.Err() != nil {
			return false
		}
		var fields [10][]byte
		n := 0
		for word := range bytes.FieldsSeq(scan.Bytes()) {
			fields[n] = word
			n++
			if n == len(fields) {
				break
			}
		}
		if n < len(fields) || len(fields[1]) != 13 || fields[1][8] != ':' {
			continue
		}
		port, err := strconv.ParseUint(string(fields[1][9:]), 16, 16)
		if err != nil {
			continue
		}
		for i, expected := range s.udp {
			if uint16(port) != expected {
				continue
			}
			ip, e := strconv.ParseUint(string(fields[1][:8]), 16, 32)
			if e != nil || ip != loopback || ids[i] != "" || string(fields[2]) != "00000000:0000" || string(fields[3]) != "07" {
				return false
			}
			inode, e := strconv.ParseUint(string(fields[9]), 10, 64)
			if e != nil || inode == 0 {
				return false
			}
			ids[i] = "socket:[" + string(fields[9]) + "]"
		}
	}
	if scan.Err() != nil || reader.N == 0 || ids[0] == "" || ids[1] == "" || ids[0] == ids[1] {
		return false
	}
	fd, err := os.Open(dir + "/fd")
	if err != nil {
		return false
	}
	defer fd.Close()
	for limit := 0; limit < 512 && ctx.Err() == nil; limit += 16 {
		names, err := fd.Readdirnames(16)
		for _, name := range names {
			target, e := os.Readlink(dir + "/fd/" + name)
			if e != nil || target == "" {
				continue
			}
			for i, id := range ids {
				if id == target {
					ids[i] = ""
				}
			}
			if ids[0] == "" && ids[1] == "" {
				return ctx.Err() == nil && s.Alive()
			}
		}
		if err != nil || len(names) == 0 {
			break
		}
	}
	return false
}
