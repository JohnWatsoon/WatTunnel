//go:build !linux

package main

import (
	"context"

	wat "github.com/JohnWatsoon/WatTunnel/wat"
)

type kernFwdOS struct{}

func kfSweep(bool) {}

func (f *kernFwd) runEntry(context.Context) { f.set("off", "needs Linux") }

func (f *kernFwd) runExit(context.Context) {}

func (f *kernFwd) handle(uint64, map[string]any) (map[string]any, int) {
	return map[string]any{"why": "needs Linux"}, wat.CodeBadRequest
}

func (f *kernFwd) close() {}
