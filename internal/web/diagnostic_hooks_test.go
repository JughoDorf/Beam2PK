package web

import (
	"encoding/json"
	"strings"
	"testing"

	"beam2pk/internal/router/keenetic"
)

func TestHookDiagnosticSources(t *testing.T) {
	for _, tc := range []struct{ detail, want string }{
		{" Проверьте входящий трафик (PREROUTING).", "PREROUTING"},
		{" Проверьте пересылку (FORWARD).", "FORWARD"},
		{" Проверьте исходящий трафик (POSTROUTING).", "NAT, POSTROUTING"},
		{" Не подтверждён путь WireGuard через TUN.", "WireGuard"},
		{" Нет счётчиков TCP и UDP.", "счётчики TCP и UDP"},
		{" Сброшены счётчики правил TUN.", "Сброшены счётчики"},
		{"", "Временные правила"},
	} {
		msg := keenetic.ErrHooks.Error() + tc.detail
		for _, source := range []string{"Событие Keenetic. ", "Плановая проверка. ", "Ручная проверка. ", ""} {
			stage, summary := diagnosticLabel("", source+msg)
			if stage != "Перехват трафика" || !strings.HasPrefix(summary, source) || !strings.Contains(summary, tc.want) {
				t.Fatalf("unexpected label for %q: %q, %q", source+msg, stage, summary)
			}
		}
		_, summary := diagnosticLabel("Контроль VPN", msg+" Защита VPN не подтверждена.")
		if !strings.Contains(summary, tc.want) {
			t.Fatalf("lost terminal cause: %q", summary)
		}
	}
}

func TestDistinguishRepairFromRecapture(t *testing.T) {
	a := &app{}
	msg := recheckTUN + "Событие Keenetic. " + keenetic.ErrHooks.Error() + " Проверьте пересылку (FORWARD)."
	a.record("Правила TUN восстановлены по событию роутера. Узел VPN сохранён.")
	for i := 0; i < 30; i++ {
		a.record(msg)
	}
	events := a.diagnosticHistory()
	if len(events) != 2 || events[0].Count != 30 || !strings.Contains(events[0].Summary, "FORWARD") || !strings.Contains(events[0].Summary, "без снятия") || !strings.Contains(events[1].Summary, "прямой выход") {
		t.Fatal(events)
	}
	_, unsafe := diagnosticLabel("", msg+" private.example")
	if strings.Contains(unsafe, "private") || strings.Contains(unsafe, "без снятия") {
		t.Fatal(unsafe)
	}
}

func TestHookHistoryRedactsDetailsAndSeparatesSources(t *testing.T) {
	const eventSource = "Событие Keenetic. "
	const cronSource = "Плановая проверка. "
	msg := keenetic.ErrHooks.Error() + " Проверьте пересылку (FORWARD)."
	a := &app{}
	a.record(eventSource + msg)
	a.record(cronSource + msg)
	a.record(cronSource + msg)
	history := a.diagnosticHistory()
	if len(history) != 2 || history[0].Count != 2 || !strings.HasPrefix(history[0].Summary, cronSource) ||
		!strings.HasPrefix(history[1].Summary, eventSource) {
		t.Fatal("source lost or repeated observations incorrectly merged")
	}
	a.history = nil
	for _, source := range []string{"", eventSource, cronSource, "Неизвестный источник. "} {
		a.record(source + msg + " secret.invalid")
	}
	a.record(eventSource + cronSource + msg)
	a.record(eventSource + msg + " Защита VPN не подтверждена.")
	wire, err := json.Marshal(a.diagnosticHistory())
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []string{"secret.invalid", "FORWARD", eventSource, cronSource, "Неизвестный источник"} {
		if strings.Contains(string(wire), denied) {
			t.Fatal("unrecognized hook text reached diagnostics")
		}
	}
}

func TestHookHistoryBoundedTimeline(t *testing.T) {
	a := &app{}
	cause := "Событие Keenetic. " + keenetic.ErrHooks.Error() + " Проверьте пересылку (FORWARD)."
	a.recordAt(recheckTUN+cause, 10)
	for ts := int64(11); ts <= 20; ts++ {
		a.recordAt(restoredTUN+cause, ts)
	}
	h := a.diagnosticHistory()
	if len(h) != 2 || h[0].Count != 10 || h[0].FirstAt != 11 || h[0].At != 20 || !strings.Contains(h[0].Summary, "вернула недостающие") || !strings.Contains(h[1].Summary, "не добавляла") || h[1].RecentAt != nil {
		t.Fatal(h)
	}
	a.recordAt(restoredTUN+cause, 21)
	if len(h[0].RecentAt) != 8 || len(a.history[0].RecentAt) != 8 {
		t.Fatal("unbounded timestamps")
	}
	for i, ts := range h[0].RecentAt {
		if ts != int64(13+i) || a.history[0].RecentAt[i] != ts+1 {
			t.Fatal("snapshot changed or timestamp lost", h, a.history)
		}
	}
	// A backward clock adjustment starts a separate group.
	a.recordAt(restoredTUN+cause, 15)
	if got := a.diagnosticHistory(); len(got) != 3 || got[0].Count != 0 || got[0].RecentAt != nil {
		t.Fatal("merged across clock rollback", got)
	}
}
