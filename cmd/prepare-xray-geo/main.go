// Install a verified offline geo pair for the currently selected subscription.
// This utility does not download assets or change any routes.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"beam2pk/internal/probe"
	"beam2pk/internal/subs"
)

func main() {
	root, e := os.UserConfigDir()
	if e != nil {
		log.Fatal("Не найден каталог настроек")
	}
	dir := flag.String("data-dir", filepath.Join(root, "Beam2PK", "pc"), "Beam2PK library")
	from := flag.String("from", "", "directory containing geoip.dat and geosite.dat")
	ip := flag.String("geoip-sha256", "", "verified digest of geoip.dat")
	site := flag.String("geosite-sha256", "", "verified digest of geosite.dat")
	flag.Parse()
	if *from == "" || len(*ip) != 64 || len(*site) != 64 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if _, e = os.Stat(filepath.Join(*dir, "subs.json")); e != nil {
		log.Fatal("Нет библиотеки Beam2PK")
	}
	l, e := subs.Open(*dir)
	s := l.Current()
	if e != nil || s == nil || s.Kind != "url" || s.Format != "Xray JSON" {
		log.Fatal("Выберите URL-подписку Xray JSON")
	}
	if e = probe.InstallGeo(*dir, s.ID, *from, [2]string{*ip, *site}); e != nil {
		log.Fatal("Комплект уже установлен или файлы не прошли проверку. Существующие файлы сохранены.")
	}
	fmt.Println("Обе геобазы установлены для выбранной подписки. Режим не изменён.")
}
