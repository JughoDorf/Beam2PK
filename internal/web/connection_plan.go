package web

import (
	"errors"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
)

// Propose only a transport for the imported format. Never downgrade a
// full profile to a list of exits: DNS, denials and IP rules would be lost.
type connectionPlan struct {
	Mode    string `json:"mode"`
	Engine  string `json:"engine"`
	Reason  string `json:"reason"`
	Blocked obj    `json:"-"`
}

func profileEngine(mihomo bool) string {
	if mihomo {
		return "mihomo"
	}
	return "xray"
}

func planForDevice(trial *keenetic.Trial, mihomo bool) connectionPlan {
	runner := probe.ProfileRunner(false)
	if mihomo {
		runner = probe.GatewayRunner()
	}
	if !runner.Installed() {
		return chooseConnection(mihomo, false, nil, nil)
	}
	common := trial.ModeBlocker("tproxy", mihomo)
	var tun error
	if common == nil {
		tun = probe.CheckTUN(mihomo)
	}
	return chooseConnection(mihomo, true, common, tun)
}

func chooseConnection(mihomo, installed bool, common, tun error) connectionPlan {
	p := connectionPlan{Engine: profileEngine(mihomo), Blocked: obj{}}
	p.Reason = "Xray сохраняет параметры профиля JSON."
	if mihomo {
		p.Reason = "Mihomo обрабатывает список серверов без правил Xray."
	}
	switch {
	case !installed:
		p.Reason = "Для полного профиля JSON нужен установленный Xray."
		if mihomo {
			p.Reason = "Для списка серверов нужен установленный Mihomo."
		}
		p.Blocked["tun"], p.Blocked["tproxy"] = p.Reason, p.Reason
	case common != nil:
		p.Reason = recoveryHint(common)
		p.Blocked["tun"], p.Blocked["tproxy"] = p.Reason, p.Reason
	case tun != nil:
		p.Mode = "tproxy"
		p.Blocked["tun"] = recoveryHint(tun)
		p.Reason += " TUN недоступен. Поддержка TProxy будет проверена до включения перехвата."
	default:
		p.Mode = "tun"
		p.Reason += " Доступен виртуальный интерфейс TUN для TCP и UDP по IPv4."
	}
	return p
}

func (p connectionPlan) accept(o networkOptions) error {
	if p.Mode == "" {
		return errors.New(p.Reason)
	}
	if p.Mode != o.Mode || o.Engine != "" && o.Engine != p.Engine {
		return errors.New("Доступный режим VPN изменился. Откройте настройки подключения заново.")
	}
	return nil
}
