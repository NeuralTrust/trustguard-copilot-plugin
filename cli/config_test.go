package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnvironmentConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_COPILOT_CONFIG", filepath.Join(dir, "missing-user.json"))
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_env")
	t.Setenv("TRUSTGUARD_DATA_URL", "https://env.example")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "closed")

	cfg := loadConfig()
	if cfg.APIKey != "tgk_env" || cfg.DataURL != "https://env.example" || cfg.FailMode != "closed" {
		t.Fatalf("unexpected env config: %+v", cfg)
	}
}

func TestManagedModeLocksCollectorSettings(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"api_key":"tgk_managed","data_url":"https://managed.example","fail_mode":"closed","transform_action":"deny","events":{"preToolUse":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"api_key":"tgk_user","data_url":"https://user.example","fail_mode":"open","transform_action":"allow","events":{"preToolUse":false},"timeout_ms":1234,"max_content_bytes":10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_COPILOT_CONFIG", user)
	t.Setenv("TRUSTGUARD_API_KEY", "tgk_env")
	t.Setenv("TRUSTGUARD_TRANSFORM_ACTION", "allow")
	t.Setenv("TRUSTGUARD_TIMEOUT_MS", "1")

	cfg := loadConfig()
	if cfg.APIKey != "tgk_managed" || cfg.DataURL != "https://managed.example" || cfg.FailMode != "closed" {
		t.Fatalf("managed fields were overridden: %+v", cfg)
	}
	if cfg.TimeoutMS != defaultTimeoutMS || cfg.MaxContentBytes != defaultMaxContentBytes {
		t.Fatalf("managed limits were overridden: %+v", cfg)
	}
	if cfg.TransformAction != "deny" || !cfg.eventEnabled("PreToolUse") {
		t.Fatalf("managed enforcement preferences were weakened: %+v", cfg)
	}
}

func TestManagedBrokerSettingLocksIt(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.json")
	user := filepath.Join(dir, "user.json")
	if err := os.WriteFile(system, []byte(`{"broker":"auto","fail_mode":"closed"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"broker":"off","broker_endpoint":"/tmp/user.sock"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG", system)
	t.Setenv("TRUSTGUARD_COPILOT_CONFIG", user)
	t.Setenv("TRUSTGUARD_BROKER", "off")
	t.Setenv("TRUSTGUARD_FAIL_MODE", "open")

	cfg := loadConfig()
	if !cfg.managed || cfg.Broker != "auto" || cfg.BrokerEndpoint != "" || cfg.FailMode != "closed" {
		t.Fatalf("a managed broker setting must lock the broker and fail mode: %+v", cfg)
	}
	if cfg.brokerEndpoint() != defaultBrokerEndpoint() {
		t.Fatalf("want the agent's endpoint, got %q", cfg.brokerEndpoint())
	}
}

func TestBrokerDefaultsToAutoAndEnvTurnsItOff(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG", filepath.Join(dir, "missing-system.json"))
	t.Setenv("TRUSTGUARD_COPILOT_CONFIG", filepath.Join(dir, "missing-user.json"))
	if cfg := loadConfig(); cfg.Broker != "auto" || cfg.brokerEndpoint() != defaultBrokerEndpoint() {
		t.Fatalf("want broker auto by default, got %+v", cfg)
	}
	t.Setenv("TRUSTGUARD_BROKER", "off")
	if cfg := loadConfig(); cfg.brokerEndpoint() != "" {
		t.Fatalf("TRUSTGUARD_BROKER=off must turn the broker off, got %+v", cfg)
	}
}

func TestStandardManagedConfigTakesPrecedence(t *testing.T) {
	dir := t.TempDir()
	standard, other := filepath.Join(dir, "standard.json"), filepath.Join(dir, "other.json")
	previous := defaultSystemConfigPath
	defaultSystemConfigPath = func() string { return standard }
	t.Cleanup(func() { defaultSystemConfigPath = previous })
	t.Setenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG", other)
	t.Setenv("TRUSTGUARD_COPILOT_CONFIG", filepath.Join(dir, "missing-user.json"))
	writeFile(t, `{"api_key":"tgk_other","fail_mode":"open"}`, other)

	if cfg := loadConfig(); cfg.APIKey != "tgk_other" {
		t.Fatalf("the named file should be read when the standard one is absent: %+v", cfg)
	}
	writeFile(t, `{"api_key":"tgk_standard","fail_mode":"closed"}`, standard)
	if cfg := loadConfig(); cfg.APIKey != "tgk_standard" || cfg.FailMode != "closed" {
		t.Fatalf("the managed file should win: %+v", cfg)
	}
}
