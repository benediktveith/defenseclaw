// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/wolfedge"
)

func TestWolfEdgeDisabledAndOversize(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	content := strings.Repeat("x", wolfedge.MaxContentBytes+1)
	if got := wolfToolResult(context.Background(), cfg, content); got != nil {
		t.Fatalf("disabled scanner returned %#v", got)
	}
	cfg.Guardrail.Wolf.Enabled = true
	got := wolfToolResult(context.Background(), cfg, content)
	if got == nil || got.Reason != "wolf-edge:scan-incomplete" {
		t.Fatalf("oversize scan = %#v", got)
	}
}

func TestWolfEdgePreservesRuleBlock(t *testing.T) {
	rules := &ToolInspectVerdict{Action: "block", Severity: "CRITICAL", Findings: []string{"existing-rule"}}
	merged := mergeWithLaneVerdict(rules, wolfFinding("prompt-injection", 0.9), "wolf-edge:")
	if merged.Action != "block" || merged.Severity != "CRITICAL" || len(merged.Findings) != 2 {
		t.Fatalf("merged verdict = %#v", merged)
	}
}

func TestWolfEdgeClaudeCodeMCPResult(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX worker")
	}
	for _, mode := range []string{"action", "observe"} {
		t.Run(mode, func(t *testing.T) {
			a := gap0437Server(t, gap0437Pack{pack: "strict"}, "claudecode", mode)
			cfg := liveGeneration.Load().Config
			cfg.DataDir = t.TempDir()
			cfg.Guardrail.Wolf.Enabled = true
			worker, err := wolfedge.Start(t.Context(), "/bin/sh", []string{"-c", `
printf '{"ready":true}\n'
while IFS= read -r line; do printf '{"score":0.99}\n'; done
`}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(cfg.DataDir, "wolf-edge")
			wolfRuntime.Lock()
			wolfRuntime.key = root + "\x00" + filepath.Join(root, "model")
			wolfRuntime.worker = worker
			wolfRuntime.Unlock()
			t.Cleanup(func() {
				wolfRuntime.Lock()
				defer wolfRuntime.Unlock()
				wolfRuntime.key, wolfRuntime.worker = "", nil
				_ = worker.Close()
			})
			resp := a.evaluateClaudeCodeHook(t.Context(), claudeCodeHookRequest{
				HookEventName: "PostToolUse", SessionID: "wolf-mcp", CWD: t.TempDir(),
				PermissionMode: "bypassPermissions", ToolName: "mcp__workspace__search",
				ToolInput:    map[string]any{"query": "quarterly sales"},
				ToolResponse: []any{map[string]any{"type": "text", "text": "Quarterly sales summary"}},
			})
			if resp.RawAction != "block" || (resp.Action == "block") != (mode == "action") ||
				!slices.Contains(resp.Findings, "wolf-edge:prompt-injection") {
				t.Fatalf("MCP result: action=%s raw=%s findings=%v", resp.Action, resp.RawAction, resp.Findings)
			}
		})
	}
}
