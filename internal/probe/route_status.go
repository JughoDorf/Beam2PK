package probe

import (
	"context"
	"strings"
)

// Accept one plain, fully qualified ASCII name. It is only compared with
// the local index. No user-supplied name reaches a dialer or a resolver.
func DiagnosticDomain(text string) string {
	if len(text) > 254 {
		return ""
	}
	name := strings.TrimSuffix(strings.ToLower(text), ".")
	if !routeDomain(name) {
		return ""
	}
	return name
}

// A domain typed into the form may only reach the local rule index. The
// active checks below use a closed list and cannot take a user-supplied URL.
func diagnosticNames(domain, service string) []string {
	if domain != "" {
		if service != "" || DiagnosticDomain(domain) == "" {
			return nil
		}
		return []string{DiagnosticDomain(domain)}
	}
	switch service {
	case "chatgpt":
		return []string{"chatgpt.com", "desktop.chat.openai.com", "auth.openai.com", "ws.chatgpt.com", "cdn.oaistatic.com", "files.oaiusercontent.com"}
	case "youtube":
		return []string{"www.youtube.com", "youtubei.googleapis.com", "i.ytimg.com", "redirector.googlevideo.com"}
	}
	return nil
}

func (s *localSession) CheckRoutes(ctx context.Context, domain, service string) ([]RouteExplanation, []ChatCheck, string) {
	if !s.runner.Gateway || s.runner.LocalOnly || !s.Alive() || ctx.Err() != nil {
		return nil, nil, ""
	}
	names := diagnosticNames(domain, service)
	if len(names) == 0 {
		return nil, nil, ""
	}
	dns := "DNS роутера и зашифрованный DNS клиента не перенаправляются в резолвер подписки."
	if s.profileDNS {
		dns = "Для обычных внешних запросов на порту 53 настроен DNS профиля с учётом явных правил. Локальный DNS роутера и зашифрованный DNS клиента обрабатываются отдельно."
	}
	routes := s.ExplainRoutes(ctx, names)
	if domain != "" || len(routes) != len(names) || !s.Alive() || ctx.Err() != nil {
		return routes, nil, dns
	}
	// One temporary cancellation watcher, stopped when this request ends.
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-s.Done():
			cancel()
		case <-child.Done():
		}
	}()
	if service == "youtube" {
		return routes, checkVideoRoutes(child, s.address, routes), dns
	}
	return routes, checkChatRoutes(child, s.address, routes), dns
}
