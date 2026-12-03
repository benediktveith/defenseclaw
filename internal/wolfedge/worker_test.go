// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package wolfedge

import (
	"context"
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestWorkerCancelsAndRejectsLateReply(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX worker")
	}
	w, err := Start(t.Context(), "/bin/sh", []string{"-c", `
printf '{"ready":true}\n'
IFS= read -r line
IFS= read -r line
printf '{"score":0.99}\n'
`}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := w.Scan(ctx, "pending"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("scan error = %v", err)
	}
	if _, err := w.Scan(t.Context(), "next"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("worker after timeout = %v", err)
	}
}
