// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestWolfEdgeYAMLRoundTrip(t *testing.T) {
	raw, err := yaml.Marshal(GuardrailConfig{})
	if err != nil || bytes.Contains(raw, []byte("wolf:")) {
		t.Fatalf("disabled configuration encoded as %q: %v", raw, err)
	}
	want := WolfEdgeConfig{Enabled: true, ModelDir: "/models/wolf"}
	raw, err = yaml.Marshal(GuardrailConfig{Wolf: want})
	if err != nil {
		t.Fatal(err)
	}
	var cfg GuardrailConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil || cfg.Wolf != want {
		t.Fatalf("Wolf configuration = %#v: %v", cfg.Wolf, err)
	}
}

func TestWolfEdgeRuntimeConfig(t *testing.T) {
	cfg, err := LoadRuntimeV8FromBytes("config.yaml", []byte(`config_version: 8
guardrail:
  wolf:
    enabled: true
    model_dir: /models/wolf
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Guardrail.Wolf; !got.Enabled || got.ModelDir != "/models/wolf" {
		t.Fatalf("Wolf configuration = %#v", got)
	}
}
