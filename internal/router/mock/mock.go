// Package mock provides an in-memory proxy session for tests only.
package mock

import (
	"beam2pk/internal/probe"
	"context"
)

type Router struct {
	Running bool
	Result  probe.Result
}

func (r *Router) Alive() bool { return r.Running }
func (r *Router) Stop()       { r.Running = false }
func (r *Router) Check(context.Context) probe.Result {
	if !r.Running {
		return probe.Result{Problem: probe.Failed}
	}
	return r.Result
}
