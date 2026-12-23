package subs

import (
	"net/http"
	"strings"
)

// Only display locally authored explanations, never provider text or request URLs.
type refusal string

func (r refusal) Error() string { return string(r) }
func (r refusal) Unwrap() error { return ErrDenied }

const (
	deviceLimit  refusal = "Провайдер сообщил о лимите устройств. Проверьте свободные места в личном кабинете."
	deviceNeeded refusal = "Провайдер требует HWID. Проверьте, разрешён ли Beam2PK и есть ли свободное место для этого устройства."
	unsupported  refusal = "Вместо профилей получено сообщение о несовместимом клиенте или HWID. Уточните у провайдера поддержку Beam2PK или запросите конфигурацию для Mihomo."
	revoked      refusal = "Провайдер сообщил об удалении устройства. Проверьте его статус в кабинете."
	forbidden    refusal = "HTTP 403. Провайдер отказал в доступе без уточнения причины. Проверьте разрешённые приложения и устройства в кабинете."
	unauthorized refusal = "HTTP 401. Провайдер не принял авторизацию. Проверьте актуальность ссылки на подписку."
)

func refusalText(text string) error {
	s := strings.ToLower(text)
	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(s, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has("subscription expired", "подписка истекла", "срок подписки истёк"):
		return ErrExpired
	case has("device revoked", "устройство удалено"):
		return revoked
	case has("device limit reached", "лимит устройств", "maximum devices reached"):
		return deviceLimit
	case has("hwid required", "hwid is required", "требуется hwid", "hwid missing"):
		return deviceNeeded
	case has("приложение не поддерживается", "unsupported client", "unsupported app", "выключен hwid", "hwid disabled"):
		return unsupported
	}
	return nil
}
func refusalHeaders(resp *http.Response) error {
	yes := func(h string) bool { return strings.EqualFold(strings.TrimSpace(resp.Header.Get(h)), "true") }
	switch {
	case yes("X-Hwid-Max-Devices-Reached"):
		return deviceLimit
	case yes("X-Hwid-Not-Supported"):
		return unsupported
	case yes("X-Hwid-Required"):
		return deviceNeeded
	case yes("X-Hwid-Limit"):
		return refusal("Провайдер указал ограничение HWID. Проверьте условия привязки устройства в личном кабинете.")
	case resp.StatusCode == 401:
		return unauthorized
	case resp.StatusCode == 403:
		return forbidden
	}
	return nil
}
