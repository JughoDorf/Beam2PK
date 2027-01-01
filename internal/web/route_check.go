package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"beam2pk/internal/probe"
)

type routeQuery struct {
	RunID   string `json:"runID"`
	Capture string `json:"capture"`
	Domain  string `json:"domain"`
	Service string `json:"service"`
}

type routeChecker interface {
	probe.Session
	CheckRoutes(context.Context, string, string) ([]probe.RouteExplanation, []probe.ChatCheck, string)
}

// Only the authenticated home gate dispatches this operation. Status GETs,
// background jobs and exported diagnostics never run external checks.
func (a *app) serveRouteCheck(w http.ResponseWriter, r *http.Request) {
	var q routeQuery
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 768))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.RunID == "" || q.Capture == "" ||
		(q.Service == "" && probe.DiagnosticDomain(q.Domain) == "") ||
		(q.Service != "" && (q.Service != "chatgpt" && q.Service != "youtube" && q.Service != "egress" || q.Domain != "")) {
		send(w, 400, obj{"error": "Введите домен без пути и порта или выберите сервис для проверки."})
		return
	}
	q.Domain = probe.DiagnosticDomain(q.Domain)
	code, body := a.checkRoutes(r.Context(), q)
	send(w, code, body)
}

func (a *app) routeTarget(q routeQuery) routeChecker {
	v := a.vpn
	if v == nil || v.network == nil || v.link == nil || v.stopped || v.runID == "" || v.runID != q.RunID ||
		v.udp.capture == "" || v.udp.capture != q.Capture || !v.link.Valid() || a.conn.viaRelay || a.updating {
		return nil
	}
	core, ok := a.conn.core.(routeChecker)
	if !ok || a.captureReady(v, core) != nil {
		return nil
	}
	if _, ok := a.confirmation(time.Now().Unix()); !ok {
		return nil
	}
	return core
}

func udpNote(r *probe.UDPReport) string {
	if r == nil {
		return "UDP отдельно не проверялся. Доступен ручной замер в диагностике."
	}
	sent, n := r.Primary.Sent, len(r.Primary.MS)
	if r.Backup != nil {
		sent += r.Backup.Sent
		n += len(r.Backup.MS)
	}
	if age := time.Now().Unix() - r.At; age < 0 || age > 300 {
		return "Нет свежего замера UDP. Запустите отдельную проверку в диагностике."
	}
	return fmt.Sprintf("За последние пять минут серверы проверки ответили на %d из %d запросов. Это отдельный тест UDP. По нему нельзя судить о работе приложения или QUIC.", n, sent)
}

func (a *app) checkRoutes(parent context.Context, q routeQuery) (int, obj) {
	const stale = "VPN изменился или проходит проверку. Обновите сводку."
	// Share the manual UDP slot and its capture-scoped cancellation. Never
	// hold the gateway lock while reading geodata or waiting for the network.
	if !a.udpMu.TryLock() {
		return 409, obj{"error": "Дождитесь окончания диагностики."}
	}
	defer a.udpMu.Unlock()
	if !a.mu.TryLock() {
		return 409, obj{"error": stale}
	}
	core := a.routeTarget(q)
	if core == nil || parent.Err() != nil {
		a.mu.Unlock()
		return 409, obj{"error": stale}
	}
	if q.Service != "" && time.Now().Before(a.serviceNext) {
		a.mu.Unlock()
		return 429, obj{"error": "Проверка сервисов доступна один раз в 30 секунд."}
	}
	if q.Service != "" {
		a.serviceNext = time.Now().Add(30 * time.Second)
	}
	v := a.vpn
	endpoint := v.endpointDNS
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	detach := context.AfterFunc(parent, cancel)
	defer detach()
	defer cancel()
	v.udp.cancel = cancel
	a.mu.Unlock()
	if q.Service == "egress" {
		reader, ok := core.(interface {
			Egress(context.Context) probe.EgressSample
		})
		var result probe.EgressSample
		if ok {
			result = reader.Egress(ctx)
		}
		if !a.mu.TryLock() {
			return 409, obj{"error": stale}
		}
		defer a.mu.Unlock()
		if a.vpn != v || v.udp.capture != q.Capture || a.routeTarget(q) != core || ctx.Err() != nil {
			return 409, obj{"error": stale}
		}
		v.udp.cancel = nil
		return 200, obj{"runID": q.RunID, "capture": q.Capture, "observed": "unknown", "egress": result}
	}
	routes, checks, dns := core.CheckRoutes(ctx, q.Domain, q.Service)
	// Service checks are explicit and rate-limited. Never resolve a
	// user-supplied domain. Leave time to return the main diagnostic.
	var endpointStatus string
	if deadline, ok := ctx.Deadline(); q.Service != "" && len(routes) > 0 && ok && time.Until(deadline) > 2*time.Second {
		child, stop := context.WithTimeout(ctx, 1500*time.Millisecond)
		endpointStatus = endpoint.Check(child)
		stop()
	}
	if !a.mu.TryLock() {
		return 409, obj{"error": stale}
	}
	defer a.mu.Unlock()
	if a.vpn != v || v.udp.capture != q.Capture || a.routeTarget(q) != core || parent.Err() != nil {
		return 409, obj{"error": stale}
	}
	v.udp.cancel = nil
	if ctx.Err() != nil || len(routes) == 0 {
		return 408, obj{"error": "Маршрут подтвердить не удалось. Настройки не изменены."}
	}
	// No observation of a particular LAN flow is available. The HTTP
	// response from the loopback proxy cannot establish the egress path.
	return 200, obj{"runID": q.RunID, "capture": q.Capture, "mode": v.network.Mode, "at": time.Now().Unix(), "service": q.Service,
		"observed": "unknown", "routes": routes, "checks": checks, "dns": dns, "endpointDNS": endpointStatus, "udp": udpNote(v.udp.result)}
}
