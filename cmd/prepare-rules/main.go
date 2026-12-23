// This optional build helper is separate from beam2pk. It never runs in the panel.
package main

import (
	"beam2pk/internal/routing"
	"bytes"
	"errors"
	"flag"
	"log"
	"os"
	"path/filepath"
)

func prepare(dir string, file routing.File) error {
	src, e := os.Open(filepath.Join("deployment", "keenetic", "data", file.Path))
	if e != nil {
		return e
	}
	defer src.Close()
	data, e := file.Read(src)
	if e != nil {
		return e
	}
	dest := filepath.Join(dir, filepath.Base(file.Path))
	if st, err := os.Lstat(dest); err == nil {
		if st.Mode().IsRegular() && st.Size() == int64(len(data)) {
			previous, err := os.ReadFile(dest)
			if err == nil && bytes.Equal(previous, data) {
				return nil
			}
		}
		return errors.New("В каталоге уже есть другой файл правил. Укажите пустой каталог через -dir.")
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, e := os.CreateTemp(dir, ".mrs-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(data)
	if err := tmp.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return os.Rename(tmp.Name(), dest)
}
func main() {
	dir := flag.String("dir", "bin/rules", "destination directory")
	flag.Parse()
	if e := os.MkdirAll(*dir, 0700); e != nil {
		log.Fatal(e)
	}
	for _, f := range routing.Files {
		if e := prepare(*dir, f); e != nil {
			log.Fatal(e)
		}
	}
	log.Print("Файлы маршрутизации РФ проверены и сохранены.")
}
