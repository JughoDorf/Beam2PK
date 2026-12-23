package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// setup-home.sh disables terminal echo and restores it on exit or a signal.
func promptPassword(in io.Reader, out io.Writer) ([]byte, error) {
	r := bufio.NewReaderSize(in, 1024)
	ask := func(label string) ([]byte, error) {
		fmt.Fprint(out, label, "  ")
		line, e := r.ReadSlice('\n')
		fmt.Fprintln(out)
		if e != nil || len(line) > 514 {
			clear(line)
			return nil, errors.New("Не удалось прочитать пароль.")
		}
		pass := bytes.Clone(bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r")))
		clear(line)
		return pass, nil
	}
	a, e := ask("Новый пароль Beam2PK (6–128 символов)")
	if e != nil {
		return nil, e
	}
	b, e := ask("Повторите пароль")
	defer clear(b)
	if e != nil || len(a) == 0 || !bytes.Equal(a, b) {
		clear(a)
		return nil, errors.New("Пароли не совпадают или ввод прерван.")
	}
	return a, nil
}
