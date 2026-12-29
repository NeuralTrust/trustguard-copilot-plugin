package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Config drives the hook runtime. Values resolve as env > user file > managed
// file > default — except in managed mode (see loadConfig), where the org key
// and its data-plane URL cannot be overridden by the developer.
type Config struct {
	// DataURL is the TrustGuard data-plane base URL (serves /v1/evaluate).
	DataURL string `json:"data_url"`
	// APIKey is a collector API key (tgk_…); with it no routing key is needed.
	// In enterprise deployments this is the org-wide GitHub Copilot collector key,
	// provisioned by MDM — employees do not need a NeuralTrust account.
	APIKey string `json:"api_key"`
	// FailMode decides the verdict when TrustGuard is unreachable or errors:
	// "open" allows, "closed" denies.
	FailMode string `json:"fail_mode"`
	// TransformAction is parsed so existing config files load; a mask ignores it.
	TransformAction string `json:"transform_action"`
	// ReportNotice attaches a user-visible warning when findings are report-only.
	ReportNotice *bool `json:"report_notice"`
	// TimeoutMS bounds each /v1/evaluate call.
	TimeoutMS int `json:"timeout_ms"`
	// MaxContentBytes truncates tool content sent to the guard.
	MaxContentBytes int `json:"max_content_bytes"`
	// ConsumerID is set only by MDM / TRUSTGUARD_CONSUMER_ID. When empty the
	// evaluate request omits consumer_id.
	ConsumerID string `json:"consumer_id"`
	// Events disables individual hook events, e.g. {"PostToolUse": false}.
	Events map[string]bool `json:"events"`
	// Broker is "auto" (default): when the TrustSensor endpoint agent serves
	// this hook on the device, evaluate through its local broker, which
	// authenticates the device and the person and needs no api_key. "off"
	// always evaluates with api_key.
	Broker string `json:"broker"`
	// BrokerEndpoint replaces the broker's socket (or pipe) path; for tests.
	BrokerEndpoint string `json:"broker_endpoint"`

	// managed is set when the MDM system file shipped an org API key or a
	// broker setting. Locked fields then refuse user-file and env overrides so
	// a developer cannot disable or redirect the org firewall.
	managed bool
}

const (
	defaultDataURL         = "http://localhost:8081"
	defaultFailMode        = "open"
	defaultTransformAction = "ask"
	defaultTimeoutMS       = 5000
	defaultMaxContentBytes = 256 * 1024
)

func defaultConfigPath() string {
	if p := os.Getenv("TRUSTGUARD_COPILOT_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".trustguard", "copilot.json")
}

// defaultSystemConfigPath is where MDM deploys the managed config. A variable
// so tests can place it.
var defaultSystemConfigPath = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/TrustGuard/copilot.json"
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "TrustGuard", "copilot.json")
	default:
		return "/etc/trustguard/copilot.json"
	}
}

// readSystemConfig reads the managed config. TRUSTGUARD_COPILOT_SYSTEM_CONFIG
// names another file only on a device whose standard location is not managed.
func readSystemConfig() Config {
	cfg := readManaged(defaultSystemConfigPath())
	if p := os.Getenv("TRUSTGUARD_COPILOT_SYSTEM_CONFIG"); p != "" && !cfg.managed {
		return readManaged(p)
	}
	return cfg
}

func readManaged(path string) Config {
	cfg := Config{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &cfg)
		cfg.managed = strings.TrimSpace(cfg.APIKey) != "" || strings.TrimSpace(cfg.Broker) != ""
	}
	return cfg
}

// loadConfig layers configuration for two deployment modes:
//
//   - Managed (enterprise): the MDM system file carries an api_key or a
//     broker setting. The key, its data_url, fail_mode, transform_action,
//     events, timeout, max_content_bytes and the broker settings are locked —
//     user file and env cannot replace them. Soft prefs (report_notice,
//     consumer_id) still layer normally.
//   - Local / BYO: no managed key. User file then env win, as before.
func loadConfig() Config {
	cfg := readSystemConfig()

	overlay := Config{}
	if path := defaultConfigPath(); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &overlay)
		}
	}
	applyOverlay(&cfg, overlay)
	applyEnv(&cfg)
	cfg.applyDefaults()
	return cfg
}

func applyOverlay(cfg *Config, overlay Config) {
	if overlay.DataURL != "" && !cfg.managed {
		cfg.DataURL = overlay.DataURL
	}
	if overlay.APIKey != "" && !cfg.managed {
		cfg.APIKey = overlay.APIKey
	}
	if overlay.FailMode != "" && !cfg.managed {
		cfg.FailMode = overlay.FailMode
	}
	if overlay.Broker != "" && !cfg.managed {
		cfg.Broker = overlay.Broker
	}
	if overlay.BrokerEndpoint != "" && !cfg.managed {
		cfg.BrokerEndpoint = overlay.BrokerEndpoint
	}
	if overlay.TransformAction != "" && !cfg.managed {
		cfg.TransformAction = overlay.TransformAction
	}
	if overlay.ReportNotice != nil {
		cfg.ReportNotice = overlay.ReportNotice
	}
	if overlay.TimeoutMS > 0 && !cfg.managed {
		cfg.TimeoutMS = overlay.TimeoutMS
	}
	if overlay.MaxContentBytes > 0 && !cfg.managed {
		cfg.MaxContentBytes = overlay.MaxContentBytes
	}
	if overlay.ConsumerID != "" {
		cfg.ConsumerID = overlay.ConsumerID
	}
	if overlay.Events != nil && !cfg.managed {
		cfg.Events = overlay.Events
	}
}

func applyEnv(cfg *Config) {
	if v := os.Getenv("TRUSTGUARD_DATA_URL"); v != "" && !cfg.managed {
		cfg.DataURL = v
	}
	if v := os.Getenv("TRUSTGUARD_API_KEY"); v != "" && !cfg.managed {
		cfg.APIKey = v
	}
	if v := os.Getenv("TRUSTGUARD_FAIL_MODE"); v != "" && !cfg.managed {
		cfg.FailMode = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER"); v != "" && !cfg.managed {
		cfg.Broker = v
	}
	if v := os.Getenv("TRUSTGUARD_BROKER_ENDPOINT"); v != "" && !cfg.managed {
		cfg.BrokerEndpoint = v
	}
	if v := os.Getenv("TRUSTGUARD_TRANSFORM_ACTION"); v != "" && !cfg.managed {
		cfg.TransformAction = v
	}
	if v := os.Getenv("TRUSTGUARD_TIMEOUT_MS"); v != "" && !cfg.managed {
		if ms, err := strconv.Atoi(v); err == nil {
			cfg.TimeoutMS = ms
		}
	}
	if v := os.Getenv("TRUSTGUARD_CONSUMER_ID"); v != "" {
		cfg.ConsumerID = v
	}
}

func (c *Config) applyDefaults() {
	if c.DataURL == "" {
		c.DataURL = defaultDataURL
	}
	if c.FailMode != "closed" {
		c.FailMode = defaultFailMode
	}
	if c.Broker != "off" {
		c.Broker = "auto"
	}
	switch c.TransformAction {
	case "ask", "deny", "allow":
	default:
		c.TransformAction = defaultTransformAction
	}
	if c.TimeoutMS <= 0 {
		c.TimeoutMS = defaultTimeoutMS
	}
	if c.MaxContentBytes <= 0 {
		c.MaxContentBytes = defaultMaxContentBytes
	}
}

// brokerEndpoint is where to look for the TrustSensor broker; empty when it
// is off.
func (c *Config) brokerEndpoint() string {
	if c.Broker == "off" {
		return ""
	}
	if c.BrokerEndpoint != "" {
		return c.BrokerEndpoint
	}
	return defaultBrokerEndpoint()
}

func (c *Config) timeout() time.Duration {
	return time.Duration(c.TimeoutMS) * time.Millisecond
}

func (c *Config) eventEnabled(name string) bool {
	if c.Events == nil {
		return true
	}
	enabled, found := c.Events[name]
	if !found {
		aliases := map[string]string{
			"UserPromptSubmit":      "userPromptSubmitted",
			"UserPromptTransformed": "userPromptTransformed",
			"PreToolUse":            "preToolUse",
			"PostToolUse":           "postToolUse",
			"PostToolUseFailure":    "postToolUseFailure",
		}
		enabled, found = c.Events[aliases[name]]
	}
	return !found || enabled
}

func (c *Config) reportNotice() bool {
	return c.ReportNotice == nil || *c.ReportNotice
}
