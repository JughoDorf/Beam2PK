package web

import (
	"context"
	"errors"
	"strings"
	"time"

	"beam2pk/internal/subs"
)

const previewTTL = 2 * time.Minute

var errDraft = errors.New("Предпросмотр устарел. Вернитесь к форме и проверьте данные ещё раз.")

type draft struct {
	item  subs.Subscription
	until time.Time
}

func (a *app) expireDraft() {
	if a.draft != nil && !time.Now().Before(a.draft.until) {
		a.draft = nil
	}
}
func (a *app) prepare(ctx context.Context, c command) (subs.Subscription, error) {
	var item subs.Subscription
	if len(a.lib.Items) >= 16 {
		return item, errors.New("Сохранено уже 16 подписок. Удалите ненужную.")
	}
	c.Source.URL = strings.TrimSpace(c.Source.URL)
	var e error
	if c.Source.URL != "" {
		for _, old := range a.lib.Items {
			if old.Source.URL == c.Source.URL {
				return item, errors.New("Эта ссылка уже добавлена. Выберите подписку и обновите её.")
			}
		}
		if c.Device {
			c.Source, e = deviceSource(a.dir, c.Source)
			if e != nil {
				return item, e
			}
		}
		item, e = a.fetchSubscription(ctx, c.Source)
		item.Checked = time.Now().Unix()
	} else {
		if strings.TrimSpace(c.Text) == "" {
			return item, errors.New("Вставьте ссылку, текст или выберите файл.")
		}
		item, e = subs.Parse([]byte(c.Text))
		item.Kind = "local"
		item.Title = "Мои профили"
	}
	if e != nil {
		return subs.Subscription{}, e
	}
	if ctx.Err() != nil {
		return subs.Subscription{}, errors.New("Импорт отменён.")
	}
	item.Updated = time.Now().Unix()
	item.ID = subs.ID()
	if name := subs.Label(c.Title); name != "" {
		item.Title = name
	}
	return item, nil
}

// Only the most recent preview is retained. The UI never receives raw connection data.
func (a *app) preview(ctx context.Context, c command) (obj, error) {
	a.draft = nil
	v, err := a.prepare(ctx, c)
	if err != nil {
		return nil, err
	}

	// Native Xray is always fetched fresh on launch. A preview must not retain
	// full provider JSON while waiting for user confirmation.
	for i := range v.Profiles {
		v.Profiles[i].XrayJSON = nil
	}
	a.draft = &draft{item: v, until: time.Now().Add(previewTTL)}
	rows := make([]obj, 0, len(v.Profiles))
	for _, p := range v.Profiles {
		rows = append(rows, obj{"name": p.Name, "country": p.Country, "members": len(p.Members), "network": strings.ToUpper(p.Network), "security": p.Security})
	}
	engine := "Mihomo"
	if a.trial != nil && a.trial.Profiles() && v.Kind == "url" && v.Format == "Xray JSON" {
		engine = "Xray"
	}
	return obj{"preview": true, "id": v.ID, "title": v.Title, "format": v.Format, "engine": engine, "profiles": rows, "nodes": len(v.Nodes), "skipped": v.Skipped, "duplicates": v.Duplicates, "expires": v.Expires, "ttl": int(previewTTL.Seconds())}, nil
}
