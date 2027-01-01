package web

import (
	"strings"

	"beam2pk/internal/probe"
	"beam2pk/internal/router/keenetic"
	"beam2pk/internal/subs"
)

const recheckTUN = "TUN без снятия перехвата. "
const restoredTUN = "TUN с восстановлением на месте. "
const endpointRefreshed = "При восстановлении проверен другой IP того же имени сервера. Выбор профиля сохранён."

// Keep the diagnostics vocabulary closed. Some local UI errors contain
// a specific rule, interface, subnet or file path. Map those to a stage
// and a short explanation, never append the unmatched part of a message.
// The original interactive error stays on the page that needs it.
func diagnosticLabel(stage, msg string) (string, string) {
	if msg == ndmFixed || msg == ndmUnverified {
		return "Перехват трафика", msg
	}
	// Report who observed the problem, not who caused it. Never forward a
	// driver message, even when it starts with a known source and reason.
	hook, kept := strings.CutPrefix(msg, recheckTUN)
	hook, wrote := strings.CutPrefix(hook, restoredTUN)
	for _, source := range [...]string{"Событие Keenetic. ", "Плановая проверка. ", "Ручная проверка. "} {
		if reason, ok := strings.CutPrefix(hook, source); ok {
			if summary := keenetic.HookDiagnostic(reason); summary != "" {
				if wrote && !kept {
					return "Перехват трафика", source + summary + " Панель вернула недостающие правила TUN без снятия перехвата."
				}
				if kept {
					return "Перехват трафика", source + summary + " Повторная проверка TUN прошла без снятия перехвата. Панель не добавляла правил."
				}
				return "Перехват трафика", source + summary
			}
			return "Перехват трафика", "Временные правила изменились или не подтверждены."
		}
	}
	if strings.HasPrefix(msg, keenetic.ErrHooks.Error()) {
		// Unattributed legacy events and terminal repairFailure messages.
		reason := strings.TrimSuffix(msg, " Защита VPN не подтверждена.")
		if summary := keenetic.HookDiagnostic(reason); summary != "" {
			return "Перехват трафика", summary
		}
	}
	switch {
	case msg == endpointRefreshed:
		return "DNS сервера VPN", endpointRefreshed
	case msg == "Повторная HTTPS-проверка после изменения правил прошла. Перехват ещё не подтверждён.":
		return "Проверка VPN", "После тайм-аута выбранный сервер ответил повторно. Требуется подтверждение правил."
	case msg == errBootStop.Error(), strings.Contains(msg, "удалить отметку автозапуска"):
		return "Автозапуск", "Отмена не подтверждена на накопителе. Повторите отмену до перезагрузки."
	case msg == keenetic.ErrCleanup.Error():
		return "Очистка правил", "Снятие перехвата не подтверждено. Проверьте временные правила."
	case strings.HasPrefix(msg, keenetic.ErrExpired.Error()):
		return "Защита", "Срок защиты истёк. Обновите статус перехвата."
	case strings.HasPrefix(msg, chooseAgain):
		return "Профиль", "После обновления нет однозначного совпадения. Выберите профиль и сервер вручную."
	case strings.HasPrefix(msg, "Ядро не отвечает"):
		return "Ядро", "Нет ответа от ядра VPN."
	case strings.HasPrefix(msg, "Временные правила не обнаружены"):
		return "Очистка правил", "Временные правила не обнаружены. Доступ в интернет требует отдельной проверки."
	case strings.HasPrefix(msg, "Восстановление отменено. VPN выключен"), msg == "Переподключение отменено.":
		return "Остановка", "Восстановление отменено."
	case strings.HasPrefix(msg, "VPN выключен. Перехват Beam2PK снят"):
		return "Остановка", "Перехват Beam2PK снят."
	case strings.HasPrefix(msg, "TUN включён"):
		return "Запуск VPN", "Применены правила TUN для IPv4."
	case strings.HasPrefix(msg, "TPROXY включён"):
		return "Запуск VPN", "Применены правила TProxy для IPv4."
	case strings.HasPrefix(msg, "Соединение восстановлено с выбранным сервером"):
		return "Переподключение", "Выбранный сервер прошёл проверку."
	case msg == "Правила TUN восстановлены по событию роутера. Узел VPN сохранён.", msg == "Правила TUN восстановлены. Узел VPN сохранён.":
		return "Перехват трафика", "Перехват TUN создан заново. В паузе был возможен прямой выход. Сервер сохранён."
	case msg == "Правила TProxy восстановлены. Узел VPN сохранён.":
		return "Перехват трафика", "Перехват TProxy создан заново. В паузе был возможен прямой выход. Сервер сохранён."
	case strings.HasPrefix(msg, "Правила TUN восстановлены"), strings.HasPrefix(msg, "Правила TUN проверены"):
		return "Перехват трафика", "Правила TUN восстановлены."
	case strings.HasPrefix(msg, "Правила TProxy восстановлены"):
		return "Перехват трафика", "Правила TProxy восстановлены."
	case strings.HasPrefix(msg, "Прямое соединение восстановлено"):
		return "WAN", "Прямой доступ подтверждён. Проверка VPN ещё предстоит."
	case strings.HasPrefix(msg, "Ждём интернет"), strings.HasPrefix(msg, "Ожидание интернета"):
		return "WAN", "Панель ждёт восстановления интернета."
	case strings.HasPrefix(msg, "Ждём синхронизации времени"):
		return "Часы", "Для открытия HTTPS требуется синхронизация времени."
	case strings.HasPrefix(msg, "Восстановление после перезапуска"), strings.HasPrefix(msg, "Панель перезапущена"):
		return "Автозапуск", "После перезапуска требуется проверка соединения."
	case strings.HasPrefix(msg, "Обрыв не подтверждён"), strings.HasPrefix(msg, "Интернет доступен. После"):
		return "Автозапуск", "Для этого сеанса нужен ручной запуск VPN."
	case msg == errBoot.Error():
		return "Автозапуск", "Проверьте домашнюю сеть и доступность сохранённых настроек."
	case strings.HasPrefix(msg, "Не удалось открыть домашнюю HTTPS"):
		return "Автозапуск", "Панель не смогла открыть HTTPS после синхронизации времени."
	case strings.HasPrefix(msg, "Планировщик"), strings.Contains(msg, "cron"):
		return "Планировщик", "Проверьте расписание защиты и работу cron."
	case strings.HasPrefix(msg, "Замена панели прервана"):
		return "Обновление", "Замена прервана. Проверьте накопитель и резервную копию."
	case strings.HasPrefix(msg, "Лимит повторов"), strings.HasPrefix(msg, "Переподключение остановлено"):
		return "Переподключение", "Повторы прекращены. Перед ручным запуском проверьте причину сбоя."
	case strings.HasPrefix(msg, "Восстановление отменено"):
		return "Переподключение", "Восстановление остановлено. Требуется ручная проверка."
	case strings.HasPrefix(msg, "Сервер внутри профиля"), strings.HasPrefix(msg, errMember.Error()):
		return "Профиль", "Выбранный сервер не подтверждён. Проверьте выбор вручную."
	case strings.HasPrefix(msg, "На br0"), strings.HasPrefix(msg, keenetic.ErrConflict.Error()):
		return "Перехват трафика", "Проверьте домашний мост и IPv6. Перехват поддерживает только IPv4."
	case strings.HasSuffix(msg, "Для TUN с Mihomo она должна быть свободна."), strings.HasPrefix(msg, probe.ErrTUNRange.Error()):
		return "Перехват трафика", "Служебная IPv4-сеть для TUN занята."
	case strings.HasPrefix(msg, probe.ErrTUN.Error()), strings.HasPrefix(msg, "Не подтверждена готовность интерфейса TUN"):
		return "Перехват трафика", "Интерфейс TUN недоступен или занят."
	case strings.HasPrefix(msg, "Не найдены исполняемые ip"):
		return "Перехват трафика", "Проверьте наличие ip, iptables и ipset в Entware."
	case strings.HasPrefix(msg, "Не удалось применить TProxy"):
		return "Перехват трафика", "Проверьте поддержку TPROXY для TCP и UDP."
	case strings.HasPrefix(msg, "Процесс ядра"):
		return "Ядро", "Процесс ядра или его маршрут не прошёл проверку."
	case strings.HasPrefix(msg, keenetic.ErrHooks.Error()), strings.HasPrefix(msg, "Правила TUN изменились"):
		return "Перехват трафика", "Временные правила изменились или не подтверждены."
	case strings.HasPrefix(msg, "Продление защиты"):
		return "Защита", "Срок перехвата истёк или его продление не подтверждено."
	case strings.HasPrefix(msg, "Проверка прервана"):
		return "Контроль VPN", "Проверка прервана. Причина обрыва не установлена."
	case strings.HasPrefix(msg, errDirectCheck.Error()), strings.HasPrefix(msg, "Не подтверждён прямой доступ"):
		return "WAN", "Прямой доступ в интернет не подтверждён."
	case strings.HasPrefix(msg, probe.ErrMemory.Error()):
		return "Память роутера", "Для запуска ядра недостаточно свободной памяти."
	case strings.HasPrefix(msg, "Выбранные устройства"):
		return "Устройства", "Выбранные устройства не подтверждены в домашней сети."
	case strings.HasPrefix(msg, "Срок подписки"), strings.HasPrefix(msg, "За время ожидания истёк"):
		return "Подписка", "Проверьте срок действия подписки."
	case strings.HasPrefix(msg, "Провайдер попросил отложить"):
		return "Подписка", "Провайдер ограничил частоту запросов."
	case msg == catalogWaiting, msg == catalogStop:
		return "Подписка", msg
	case strings.HasPrefix(msg, "Подписка недоступна"), strings.HasPrefix(msg, "Подписка или выбранный профиль"):
		return "Подписка", "Доступ или исходный профиль не подтверждены."
	case strings.HasPrefix(msg, "В списке «"):
		return "Маршрутизация", "Проверьте конфликт собственных правил."
	case strings.HasPrefix(msg, errDisk.Error()), strings.HasPrefix(msg, "Не удалось сохранить предупреждение"):
		return "Хранилище", "Не удалось сохранить состояние. Проверьте накопитель."
	case strings.HasPrefix(msg, "Не удалось завершить сохранённое ожидание"):
		return "Автозапуск", "Не удалось снять отметку ожидания. Проверьте накопитель."
	case strings.HasPrefix(msg, "Не удалось вернуть проверку защиты"):
		return "Планировщик", "Не удалось вернуть обычное расписание защиты."
	case strings.HasPrefix(msg, "Не удалось безопасно восстановить"):
		return "Переподключение", "Не удалось безопасно возобновить VPN."
	}

	// Only return exact, address-free built-in reasons. Any following
	// context (including raw driver errors) is deliberately discarded.
	for _, cause := range []error{errNodeTimeout, errNodeRefused} {
		if strings.HasPrefix(msg, cause.Error()) {
			return "Сервер VPN", cause.Error()
		}
	}
	for _, cause := range []error{errCheckTLS, errCheckHTTP, errCheckTime, errGatewayDirect, probe.ErrAccess} {
		if strings.HasPrefix(msg, cause.Error()) {
			return "Проверка VPN", cause.Error()
		}
	}
	for _, cause := range []error{keenetic.ErrGateMismatch, keenetic.ErrGateRead, keenetic.ErrLeaseWrite, keenetic.ErrRouteRead} {
		if strings.HasPrefix(msg, cause.Error()) {
			return "Защита", cause.Error()
		}
	}
	for _, cause := range []error{subs.ErrDenied, subs.ErrExpired, subs.ErrRateLimit, subs.ErrTimeout, subs.ErrNotFound, subs.ErrHTML, subs.ErrTLS} {
		if strings.HasPrefix(msg, cause.Error()) {
			return "Подписка", cause.Error()
		}
	}
	switch stage {
	case "Память роутера":
		return stage, "Недостаточно доступной памяти для безопасного запуска ядра."
	case "WAN":
		return stage, "Не удалось подтвердить доступ в интернет."
	case "Очистка правил":
		return stage, "Проверьте, остались ли временные правила."
	case "Подписка", "Профиль":
		return stage, "Не удалось подтвердить подписку и выбранный сервер."
	case "DNS":
		return stage, "Проверьте разрешение имён и совместимость DNS профиля."
	case "Защита", "Контроль VPN", "Проверка VPN", "Сервер VPN", "Ядро":
		return stage, "Подключение через VPN не подтверждено."
	case "Устройства", "Перехват трафика", "Правила РФ":
		return stage, "Проверьте охват устройств и выбранные правила маршрутизации."
	case "Хранилище", "Автозапуск":
		return stage, "Проверьте настройки восстановления и доступность накопителя."
	case "Запуск VPN":
		return stage, "Не удалось подтвердить безопасный запуск VPN."
	}
	return "Подключение", "Состояние изменилось. Обновите сводку."
}
