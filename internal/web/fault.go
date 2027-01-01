package web

import (
	"errors"
	"time"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/routing"
	"beam2pk/internal/subs"
	"beam2pk/internal/watchdog"
)

// Keep only panel-owned stage names and reasons. Never retain a raw
// transport error, core output, subscription title or device address.
type fault struct {
	At     int64  `json:"at"`
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
}

var (
	errNodeTimeout = errors.New("Соединение с выбранным сервером не установлено вовремя.")
	errNodeRefused = errors.New("Выбранный сервер отклонил TCP-соединение.")
	errCheckTLS    = errors.New("Не подтверждён сертификат контрольного сайта. Проверьте часы роутера.")
	errCheckHTTP   = errors.New("Контрольный сайт ответил без ожидаемого HTTP 204. Доступ через VPN не подтверждён.")
	errCheckTime   = errors.New("Истекло время HTTPS-проверки. Сервер или контрольный сайт может быть недоступен.")
)

func accessProblem(r probe.Result) error {
	switch r.Problem {
	case "tcpTimeout":
		return errNodeTimeout
	case "refused":
		return errNodeRefused
	case "targetcert":
		return errCheckTLS
	case probe.Unexpected:
		return errCheckHTTP
	case probe.Timeout:
		return errCheckTime
	}
	return probe.ErrAccess
}

func (a *app) rememberFault(stage, reason string) {
	if a.lastFault == nil {
		a.lastFault = &fault{}
	}
	*a.lastFault = fault{At: time.Now().Unix(), Stage: stage, Reason: reason}
}

func (a *app) noteFailure(err error) {
	stage := "Запуск VPN"
	switch {
	case errors.Is(err, errDirectCheck):
		stage = "WAN"
	case errors.Is(err, errBootStop), errors.Is(err, errBoot):
		stage = "Автозапуск"
	case errors.Is(err, probe.ErrMemory):
		stage = "Память роутера"
	case errors.Is(err, errDisk), errors.Is(err, errLocalCatalog):
		stage = "Хранилище"
	case errors.Is(err, routing.ErrRegionPair), errors.Is(err, routing.ErrRangeExport),
		errors.Is(err, routing.ErrRegion), errors.Is(err, routing.ErrRules):
		stage = "Правила РФ"
	case errors.Is(err, probe.ErrAddress), errors.Is(err, probe.ErrProviderResolver), errors.Is(err, probe.ErrProviderDNS), errors.Is(err, subs.ErrDNS):
		stage = "DNS"
	case errors.Is(err, subs.ErrNetwork), errors.Is(err, subs.ErrRateLimit), errors.Is(err, subs.ErrDenied),
		errors.Is(err, subs.ErrTLS), errors.Is(err, subs.ErrNotFound), errors.Is(err, subs.ErrTimeout),
		errors.Is(err, subs.ErrExpired), errors.Is(err, subs.ErrFormat), errors.Is(err, errCatalogChanged),
		errors.Is(err, subs.ErrRedirect), errors.Is(err, subs.ErrHTML), errors.Is(err, subs.ErrXrayFormat),
		errors.Is(err, subs.ErrLimit):
		stage = "Подписка"
	case errors.Is(err, probe.ErrProfile), errors.Is(err, errMember), errors.Is(err, errUnsupportedNode):
		stage = "Профиль"
	case errors.Is(err, keenetic.ErrCleanup):
		stage = "Очистка правил"
	case errors.Is(err, keenetic.ErrPeer):
		stage = "Устройства"
	case errors.Is(err, probe.ErrTUN), errors.Is(err, probe.ErrGatewayPort), errors.Is(err, probe.ErrRoutes),
		errors.Is(err, keenetic.ErrConflict), errors.Is(err, keenetic.ErrHooks):
		stage = "Перехват трафика"
	case errors.Is(err, watchdog.ErrUnavailable), errors.Is(err, keenetic.ErrGateRead),
		errors.Is(err, keenetic.ErrGateMismatch), errors.Is(err, keenetic.ErrLeaseWrite), errors.Is(err, keenetic.ErrRouteRead):
		stage = "Защита"
	case errors.Is(err, errNodeTimeout), errors.Is(err, errNodeRefused):
		stage = "Сервер VPN"
	case errors.Is(err, probe.ErrAccess), errors.Is(err, errGatewayDirect), errors.Is(err, errCheckTLS),
		errors.Is(err, errCheckHTTP), errors.Is(err, errCheckTime):
		stage = "Проверка VPN"
	case errors.Is(err, probe.ErrCore), errors.Is(err, probe.ErrXray), errors.Is(err, probe.ErrCoreSlow),
		errors.Is(err, errGatewayUnavailable), errors.Is(err, probe.ErrCoreHandshake):
		stage = "Ядро"
	}
	reason := recoveryHint(err)
	a.rememberFault(stage, reason)
	a.record(reason)
}
