package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

var errIdentityFile = errors.New("Не удалось открыть ключ и настройки HTTPS. Проверьте адрес домашней сети и файл доступа.")
var ErrEarlyClock = errors.New("Системное время раньше начала действия сертификата HTTPS.")

// Carry only the public validity boundary, never the key or credentials.
type earlyClockError struct{ notBefore time.Time }

func (e *earlyClockError) Error() string { return ErrEarlyClock.Error() }
func (e *earlyClockError) Unwrap() error { return ErrEarlyClock }

var errPassword = errors.New("Используйте пароль от 6 до 128 символов без пробелов по краям.")

const homeFile = "home-https.json"
const rounds = 600000

type identity struct {
	Certificate, Key, Salt, Verifier []byte
}

func (i *identity) setPassword(pass string) error {
	if !utf8.ValidString(pass) || utf8.RuneCountInString(pass) < 6 || utf8.RuneCountInString(pass) > 128 || strings.TrimSpace(pass) != pass || strings.ContainsAny(pass, "\x00\r\n") {
		return errPassword
	}
	i.Salt = make([]byte, 16)
	rand.Read(i.Salt)
	h, err := pbkdf2.Key(sha256.New, pass, i.Salt, rounds, 32)
	if err != nil {
		return errIdentityFile
	}
	i.Verifier = h
	return nil
}
func (i *identity) verify(pass string) bool {
	h, e := pbkdf2.Key(sha256.New, pass, i.Salt, rounds, 32)
	return e == nil && subtle.ConstantTimeCompare(i.Verifier, h) == 1
}
func (i *identity) save(dir string, create bool) error {
	tmp, err := os.CreateTemp(dir, ".home-*.tmp")
	if err != nil {
		return errIdentityFile
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(i)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		return errIdentityFile
	}
	target := filepath.Join(dir, homeFile)
	if create {
		if os.Link(tmp.Name(), target) != nil {
			return errIdentityFile
		}
	} else if os.Rename(tmp.Name(), target) != nil {
		return errIdentityFile
	}
	return nil
}

// Provision once over a trusted local channel. Never print the password or
// accept it as an argument. Changes of password keep the TLS identity.
func InitHome(dir string, addr netip.Addr, input io.Reader) (string, error) {
	if !addr.Is4() || !addr.IsPrivate() {
		return "", errIdentityFile
	}
	if _, e := os.Lstat(filepath.Join(dir, homeFile)); !os.IsNotExist(e) {
		return "", errors.New("Файл доступа уже существует. Повторная инициализация отменена.")
	}
	raw, e := io.ReadAll(io.LimitReader(input, 516))
	if e != nil || len(raw) > 514 {
		return "", errPassword
	}
	defer clear(raw)
	var id identity
	if e = id.setPassword(strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")); e != nil {
		return "", e
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return "", errIdentityFile
	}
	id.Key, e = x509.MarshalECPrivateKey(key)
	if e != nil {
		return "", errIdentityFile
	}
	sn, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if e != nil {
		return "", errIdentityFile
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: sn.Add(sn, big.NewInt(1)), Subject: pkix.Name{CommonName: "Beam2PK"}, IPAddresses: []net.IP{net.IP(addr.AsSlice())}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	id.Certificate, e = x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil || id.save(dir, true) != nil {
		return "", errIdentityFile
	}
	return fmt.Sprintf("%X", sha256.Sum256(id.Certificate)), nil
}

func readIdentity(dir string, addr netip.Addr) (identity, tls.Certificate, error) {
	var id identity
	var pair tls.Certificate
	name := filepath.Join(dir, homeFile)
	f, e := os.Lstat(name)
	if e != nil || !f.Mode().IsRegular() || f.Size() > 16384 {
		return id, pair, errIdentityFile
	}
	raw, e := os.ReadFile(name)
	if e != nil || json.Unmarshal(raw, &id) != nil || len(id.Salt) != 16 || len(id.Verifier) != 32 {
		return id, pair, errIdentityFile
	}
	key, e := x509.ParseECPrivateKey(id.Key)
	if e != nil {
		return id, pair, errIdentityFile
	}
	leaf, e := x509.ParseCertificate(id.Certificate)
	if e != nil || !key.PublicKey.Equal(leaf.PublicKey) || leaf.VerifyHostname(addr.String()) != nil || time.Now().After(leaf.NotAfter) {
		return id, pair, errIdentityFile
	}
	if time.Now().Before(leaf.NotBefore) {
		return id, pair, &earlyClockError{notBefore: leaf.NotBefore}
	}
	pair = tls.Certificate{Certificate: [][]byte{id.Certificate}, PrivateKey: key, Leaf: leaf}
	return id, pair, nil
}
