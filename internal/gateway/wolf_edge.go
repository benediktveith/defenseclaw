// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/defenseclaw/defenseclaw/internal/config"
	"github.com/defenseclaw/defenseclaw/internal/guardrail/bounded"
	"github.com/defenseclaw/defenseclaw/internal/wolfedge"
)

const wolfScanTimeout = 500 * time.Millisecond

// Hooks and the proxy share one CPU worker. Start outside of the request
// budget and report unavailable until ready. Retry failed starts with a cooldown.
var wolfRuntime struct {
	sync.Mutex
	key      string
	worker   *wolfedge.Worker
	starting bool
	retryAt  time.Time
}

func wolfToolResult(ctx context.Context, cfg *config.Config, content string) *ScanVerdict {
	if cfg == nil || !cfg.Guardrail.Wolf.Enabled || cfg.StandaloneEnterprise() ||
		cfg.SecureClientIntegration() || ManagedEnterpriseActive() || strings.TrimSpace(content) == "" {
		return nil
	}

	root := filepath.Join(cfg.DataDir, "wolf-edge")
	assets := cfg.Guardrail.Wolf.ModelDir
	if assets == "" {
		assets = filepath.Join(root, "model")
	}
	if filepath.IsAbs(root) && filepath.IsAbs(assets) && len(content) <= wolfedge.MaxContentBytes && ctx.Err() == nil {
		if worker := wolfWorker(root, assets); worker != nil {
			score, err := worker.Scan(ctx, content)
			if err == nil {
				if score < 0.5 {
					return nil
				}
				return wolfFinding("prompt-injection", score)
			}
		}
	}
	return wolfFinding("scan-incomplete", 0)
}

func (a *APIServer) inspectWolfToolResult(ctx context.Context, connector, content string, baseline *ToolInspectVerdict) *ToolInspectVerdict {
	cfg := a.decisionConfig(ctx)
	if cfg == nil || !cfg.Guardrail.Wolf.Enabled {
		return baseline
	}
	var text string
	if len(content) <= wolfedge.MaxContentBytes && json.Unmarshal([]byte(content), &text) == nil {
		content = text
	}
	finding := wolfToolResult(ctx, cfg, content)
	if finding == nil {
		return baseline
	}
	if finding.Confidence == 0 {
		unknown := bounded.Unknown(a.boundedTier(ctx, connector)).String()
		if unknown == guardrailActionConfirm {
			unknown = guardrailActionAlert
		}
		finding.Action = unknown
		raised := baseline == nil || cascadeRank(baseline.Action) < cascadeRank(unknown)
		baseline = mergeWithLaneVerdict(baseline, finding, "")
		baseline.addUninspectedMarker()
		baseline.uninspectedRaised = baseline.uninspectedRaised || raised
		return baseline
	}
	finding.Action = profileMeetActionForSeverity(ctx, cfg, connector, finding.Severity, false, true)
	return mergeWithLaneVerdict(baseline, finding, "")
}

func wolfWorker(root, assets string) *wolfedge.Worker {
	wolfRuntime.Lock()
	defer wolfRuntime.Unlock()
	key := root + "\x00" + assets
	if wolfRuntime.key == "" {
		wolfRuntime.key = key
	}
	if wolfRuntime.key != key {
		return nil
	}
	if wolfRuntime.worker != nil && !wolfRuntime.worker.Closed() {
		return wolfRuntime.worker
	}
	if !wolfRuntime.starting && !time.Now().Before(wolfRuntime.retryAt) {
		wolfRuntime.starting = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			worker, err := wolfedge.Start(ctx, filepath.Join(root, "venv", "bin", "python"),
				[]string{"-I", "-m", "defenseclaw.wolf_edge", "serve", assets}, wolfScanTimeout)
			wolfRuntime.Lock()
			defer wolfRuntime.Unlock()
			wolfRuntime.starting = false
			wolfRuntime.retryAt = time.Now().Add(30 * time.Second)
			if err == nil {
				wolfRuntime.worker = worker
			}
		}()
	}
	return nil
}

func wolfFinding(name string, confidence float64) *ScanVerdict {
	return &ScanVerdict{
		Action:         guardrailFallbackActionForSeverity("HIGH"),
		Severity:       "HIGH",
		Reason:         "wolf-edge:" + name,
		Findings:       []string{"wolf-edge:" + name},
		Scanner:        "wolf-edge",
		ScannerSources: []string{"wolf-edge"},
		Confidence:     confidence,
	}
}
