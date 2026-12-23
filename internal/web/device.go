package web

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"beam2pk/internal/subs"
)

var errIdentity = errors.New("Не удалось прочитать или сохранить идентификатор Beam2PK. Запрос провайдеру не отправлен.")

// An opt-in application installation ID, never a hardware fingerprint or a
// credential borrowed from another client. Do not rotate on retries or rejection.
func deviceSource(dir string, src subs.Source) (subs.Source, error) {
	if src.HWID != "" {
		return src, errors.New("Выберите один способ указать HWID.")
	}
	path := filepath.Join(dir, "device-id")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		id := subs.ID()
		f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return src, errIdentity
		}
		_, e = f.WriteString(id)
		if closeErr := f.Close(); e != nil || closeErr != nil {
			return src, errIdentity
		}
		data = []byte(id)
	} else if err != nil {
		return src, errIdentity
	}
	id := strings.TrimSpace(string(data))
	if _, e := hex.DecodeString(id); e != nil || len(id) != 24 {
		return src, errIdentity
	}
	src.HWID = id
	src.OS = runtime.GOOS
	if src.OS == "windows" {
		src.OS = "Windows"
	}
	src.Agent = "Beam2PK/" + Version
	return src, nil
}
