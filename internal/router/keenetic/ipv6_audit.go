package keenetic

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// Read only when the owner opens diagnostics. Do not retain addresses,
// interface names or infer LAN IPv6 from a PPP address alone.
func IPv6Audit() string {
	f, err := os.Open("/proc/net/if_inet6")
	if err != nil {
		return "Нет сведений об IPv6. Перехват охватывает только IPv4."
	}
	defer f.Close()
	globals := map[string]bool{}
	br := false
	s := bufio.NewScanner(f)
	for s.Scan() {
		parts := strings.Fields(s.Text())
		if len(parts) != 6 || len(parts[0]) != 32 {
			return "Не удалось проверить IPv6 на интерфейсах."
		}
		if parts[5] == "br0" {
			br = true
			if parts[3] != "20" {
				return "На br0 есть IPv6 вне канального сегмента. Возможен обход VPN. Панель не запускает перехват в такой сети."
			}
		}
		if parts[3] == "00" && (parts[0][0] == '2' || parts[0][0] == '3') {
			globals[parts[5]] = true
		}
	}
	if s.Err() != nil {
		return "Состояние IPv6 неизвестно."
	}
	lan := "На br0 не найден адрес IPv6."
	if br {
		lan = "На br0 только канальный IPv6."
	}
	routes, err := os.Open("/proc/net/ipv6_route")
	if err != nil {
		return lan + " Внешний маршрут IPv6 не проверен."
	}
	defer routes.Close()
	scan := bufio.NewScanner(routes)
	for scan.Scan() {
		p := strings.Fields(scan.Text())
		if len(p) == 10 && p[1] == "00" && p[0] == strings.Repeat("0", 32) && globals[p[9]] {
			flags, e := strconv.ParseUint(p[8], 16, 32)
			if e == nil && flags&1 != 0 && flags&0x200 == 0 {
				return lan + " У роутера есть внешний адрес и маршрут IPv6. Трафик устройств по IPv6 вне VPN."
			}
		}
	}
	if scan.Err() != nil {
		return lan + " Внешний маршрут IPv6 не проверен."
	}
	return lan + " Внешний IPv6 не подтверждён. VPN охватывает только IPv4."
}
