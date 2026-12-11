// Package listeners reports malicious input from the queue, as the events docs describe.
package listeners

import (
	"context"
	"log/slog"

	xssprotection "github.com/protonemedia/laravel-go-xss-protection"
	laravel "go.laravel.com"
)

var All = []laravel.Listener{
	laravel.ListenQueued(QueueAttackReport),
}

type ReportAttack struct {
	Keys []string
	Path string
	IP   string
}

func QueueAttackReport(e xssprotection.MaliciousInputFound) ReportAttack {
	return ReportAttack{Keys: e.SanitizedKeys, Path: e.Path, IP: e.IP}
}

func (j ReportAttack) Handle(ctx context.Context) error {
	slog.WarnContext(ctx, "Malicious input found.", "keys", j.Keys, "path", j.Path, "ip", j.IP)

	return nil
}
