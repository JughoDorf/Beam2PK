package main

import (
	"beam2pk/internal/engineinstall"
	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/update"
	"beam2pk/internal/watchdog"
	"beam2pk/internal/web"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	root, e := os.UserConfigDir()
	if e != nil {
		log.Fatal("Не найден каталог настроек")
	}
	addr := flag.String("listen", "127.0.0.1:8088", "Loopback address")
	dir := flag.String("data-dir", filepath.Join(root, "Beam2PK", "pc"), "Local data directory")
	serve := flag.Bool("serve", true, "Start local web panel")
	proxyPort := flag.Int("proxy-port", web.DefaultProxyPort, "Local HTTP and SOCKS5 port (1024 to 65535)")
	local := flag.Bool("router-local", false, "Router loopback only, no TPROXY, no LAN trial")
	localCheck := flag.Bool("check-local", false, "Check router core on loopback only, no subscriptions or firewall")
	trial := flag.Bool("router-lab", false, "Enable protected home VPN and optional 35-second br0 trial on Keenetic")
	profiles := flag.Bool("profile-routing", true, "Use subscription routing on the home network")
	self := flag.Bool("check-lab", false, "Check lab with no LAN capture")
	home := flag.Bool("home-https", false, "Enable authenticated HTTPS on the home bridge in addition to loopback")
	initHome := flag.Bool("init-https", false, "Initialize HTTPS once from a password supplied on stdin")
	confirmPass := flag.Bool("confirm-password", false, "Prompt twice on hidden stdin during --init-https")
	watch := flag.Bool("watchdog", false, "One-shot home VPN safety check")
	sock := flag.String("watch-socket", "", "Private control socket for cron")
	checkWatch := flag.Bool("check-watchdog", false, "Test private cron without traffic capture")
	off := flag.Bool("vpn-off", false, "Stop the home VPN using the local panel")
	firewall := flag.Bool("share-firewall", false, "Restore the dedicated WireGuard firewall on an NDM event")
	down := flag.Bool("share-down", false, "Remove the dedicated WireGuard interface after revoking the peer")
	var engine string
	flag.Func("prepare-engine", "Installer only: --prepare-engine=xray or --prepare-engine=mihomo", func(name string) error {
		if name != "xray" && name != "mihomo" {
			return errors.New("нужно выбрать xray или mihomo")
		}
		engine = name
		return nil
	})
	latest := flag.String("latest-release", "", "Installer only: check the signed stable release")
	flag.Parse()
	if *latest != "" {
		if len(os.Args) != 2 || flag.NArg() != 0 {
			log.Fatal("Используйте установщик Beam2PK")
		}
		release, err := update.LatestRelease(*latest)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(release)
		return
	}
	if engine != "" {
		if len(os.Args) != 2 || flag.NArg() != 0 {
			log.Fatal("Используйте установщик Beam2PK")
		}
		if err := engineinstall.Prepare(engine); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *firewall || *down {
		if (*firewall && *down) || keenetic.ShareFirewall(*dir, *down) != nil {
			os.Exit(1)
		}
		return
	}
	if *confirmPass && !*initHome {
		log.Fatal("Используйте setup-home.sh")
	}
	if *watch {
		if watchdog.Call(*sock) != nil {
			os.Exit(1)
		}
		return
	}
	if *checkWatch {
		if e := watchdog.Verify(); e != nil {
			log.Fatal(e)
		}
		log.Print("Cron callback OK")
		return
	}
	if !*serve || flag.NArg() != 0 {
		flag.Usage()
		return
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || host != "127.0.0.1" && host != "::1" {
		log.Fatal("Только локальный адрес 127.0.0.1 или ::1")
	}
	if *off {
		if err := watchdog.Off(*addr); err != nil {
			log.Fatal(err)
		}
		log.Print("VPN stopped")
		return
	}
	if (*home || *initHome) && (!*trial && !*local || *localCheck || *self || *home && *initHome) {
		log.Fatal("Выберите режим роутера для HTTPS")
	}
	var adapter *keenetic.Trial
	if (*local || *localCheck) && (*trial || *self) {
		log.Fatal("Выберите один режим роутера")
	}
	if *trial || *self || *local || *localCheck {
		if host != "127.0.0.1" || *proxyPort == probe.TrialPort || *dir == filepath.Join(root, "Beam2PK", "pc") {
			log.Fatal("Нужен отдельный каталог теста и IPv4 loopback")
		}
		if *local || *localCheck {
			adapter = keenetic.Local()
		} else {
			adapter, err = keenetic.New()
			// Entware can start before br0 receives its address. Bound the
			// foreground wait to the real home server, never the setup CLI.
			if *home && *trial {
				for _, seconds := range []int{1, 2, 4, 8, 15} {
					if err == nil {
						break
					}
					time.Sleep(time.Duration(seconds) * time.Second)
					adapter, err = keenetic.New()
				}
			}
		}
		if err != nil {
			log.Fatal(err)
		}
		if (*trial || *self) && *profiles {
			adapter.UseProfiles()
		}
		if *self || *localCheck {
			ctx, cancel := context.WithTimeout(context.Background(), 28*time.Second)
			defer cancel()
			if err := adapter.BeforeStart(); err != nil {
				log.Fatal(err)
			}
			runner := probe.GatewayRunner()
			runner.LocalOnly = adapter.LocalOnly()
			if err := runner.TrialSelfTest(ctx); err != nil {
				log.Fatal(err)
			}
			if adapter.LocalOnly() {
				log.Println("Mihomo loopback OK")
				return
			}
			log.Println("Mihomo loopback TCP/UDP OK")
			if err := adapter.Dry(ctx); err != nil {
				log.Fatal(err)
			}
			log.Println("Detached firewall checks OK")
			return
		}
	}
	if *initHome {
		prefix, e := keenetic.HomeIPv4()
		if e != nil {
			log.Fatal(e)
		}
		if e := os.MkdirAll(*dir, 0700); e != nil {
			log.Fatal("Не удалось создать каталог данных")
		}
		var input io.Reader = os.Stdin
		if *confirmPass {
			pass, err := promptPassword(os.Stdin, os.Stderr)
			if err != nil {
				log.Fatal(err)
			}
			defer clear(pass)
			input = bytes.NewReader(pass)
		} else if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			log.Fatal("Для скрытого ввода используйте setup-home.sh")
		}
		sum, e := web.InitHome(*dir, prefix.Addr(), input)
		if e != nil {
			log.Fatal(e)
		}
		log.Printf("Beam2PK HTTPS SHA-256 %s", sum)
		return
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal("Порт недоступен")
	}
	if *proxyPort < 1024 || *proxyPort > 65535 || ln.Addr().(*net.TCPAddr).Port == *proxyPort {
		log.Fatal("Выберите отдельный порт прокси от 1024 до 65535")
	}
	h, err := web.NewWithPort(*dir, *proxyPort)
	if err != nil {
		log.Fatal("Не удалось открыть хранилище")
	}
	if adapter != nil {
		if err := h.EnableTrial(adapter); err != nil {
			log.Fatal(err)
		}
	}
	srv := http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 105 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Printf("Beam2PK %s   http://%s/", web.Version, ln.Addr())
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	defer h.Shutdown()
	srv.BaseContext = func(net.Listener) context.Context { return ctx }
	if *home {
		shareErr := h.EnableSharing()
		if shareErr != nil {
			log.Print(shareErr)
		}
		err = startHome(ctx, *dir, *addr, h)
		// Routers without an RTC may need NTP after cold boot. Do not
		// bypass TLS validation or enable interception while waiting.
		for _, seconds := range []int{1, 2, 4, 8, 15, 30} {
			if !errors.Is(err, web.ErrEarlyClock) {
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(seconds) * time.Second):
				err = startHome(ctx, *dir, *addr, h)
			}
		}
		if err != nil {
			log.Printf("Домашний HTTPS отключён. Доступ через SSH сохранён. %v", err)
		} else if *trial && *profiles && shareErr == nil {
			if err := h.EnableBootResume(); err != nil {
				log.Print(err)
			}
		}
	}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Print("Сервер остановлен с ошибкой")
	}
}

// Keep the SSH client, watchdog and emergency CLI on the loopback listener.
// Only an absent override inherits its port. A malformed file disables LAN HTTPS.
func homeHTTPSPort(dir, addr string) (uint16, error) {
	_, value, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	invalid := errors.New("Проверьте home-port. Укажите номер порта от 1024 до 65535.")
	path := filepath.Join(dir, "home-port")
	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Size() < 4 || info.Size() > 6 {
			return 0, invalid
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, invalid
		}
		value = strings.TrimSuffix(string(data), "\n")
	} else if !os.IsNotExist(err) {
		return 0, invalid
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil || port < 1024 || strconv.FormatUint(port, 10) != value {
		return 0, invalid
	}
	return uint16(port), nil
}

func startHome(ctx context.Context, dir, addr string, app interface {
	HomeHandler(netip.Prefix, uint16) (http.Handler, *tls.Config, error)
}) error {
	port, err := homeHTTPSPort(dir, addr)
	if err != nil {
		return err
	}
	prefix, err := keenetic.HomeIPv4()
	if err != nil {
		return err
	}
	gate, tlsConfig, err := app.HomeHandler(prefix, port)
	if err != nil {
		return err
	}
	ln, err := keenetic.ListenHome(prefix, port)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: gate, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 105 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, BaseContext: func(net.Listener) context.Context { return ctx }, ErrorLog: log.New(io.Discard, "", 0)}
	context.AfterFunc(ctx, func() { server.Close() })
	log.Printf("Beam2PK HTTPS https://%s/", ln.Addr())
	go func() {
		if err := server.Serve(tls.NewListener(ln, tlsConfig)); err != nil && err != http.ErrServerClosed {
			log.Print("Остановлен домашний HTTPS")
		}
	}()
	return nil
}
