package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pngHead = "\x89PNG\r\n\x1a\n0000"

// evaluateEvent runs one native event against a TrustGuard that gives answer,
// and returns the last request it received, nil when it received none.
func evaluateEvent(t *testing.T, cfg Config, event string, input map[string]any, answer string) (*EvaluateRequest, hookOutput) {
	t.Helper()
	all, out := evaluateEvents(t, cfg, event, input, answer)
	if len(all) == 0 {
		return nil, out
	}
	return all[len(all)-1], out
}

// evaluateEvents is evaluateEvent with one answer per request; the last one repeats.
func evaluateEvents(t *testing.T, cfg Config, event string, input map[string]any, answers ...string) ([]*EvaluateRequest, hookOutput) {
	t.Helper()
	var all []*EvaluateRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := &EvaluateRequest{}
		if err := json.NewDecoder(r.Body).Decode(got); err != nil {
			t.Error(err)
		}
		all = append(all, got)
		_, _ = w.Write([]byte(answers[min(len(all), len(answers))-1]))
	}))
	defer srv.Close()
	cfg.DataURL, cfg.APIKey, cfg.Broker = srv.URL, "tgk_test", "off"
	cfg.applyDefaults()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runHookForEvent(strings.NewReader(string(raw)), &out, cfg, event); err != nil {
		t.Fatal(err)
	}
	var parsed hookOutput
	if err := json.Unmarshal([]byte(out.String()), &parsed); err != nil {
		t.Fatal(err)
	}
	return all, parsed
}

func TestFileReadIsEvaluatedAfterItsToolCall(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, "%PDF-1.4", dir, "doc.pdf")
	in := map[string]any{"cwd": dir, "sessionId": "s", "toolName": "view", "toolArgs": map[string]any{"path": "doc.pdf"}}
	const allow, ask, block, invalid = `{"status":"allow"}`, `{"status":"ask"}`, `{"status":"block"}`, `{}`
	for _, tc := range []struct {
		name, fail, call, file string
		requests               int
		want                   string
	}{
		{"both allowed", "closed", allow, allow, 2, ""},
		{"call blocked", "open", block, allow, 1, permissionDeny},
		{"file blocked", "open", allow, block, 2, permissionDeny},
		{"call asks, file allowed", "open", ask, allow, 2, permissionAsk},
		{"call asks, file blocked", "open", ask, block, 2, permissionDeny},
		{"file asks", "open", allow, ask, 2, permissionAsk},
		{"file not evaluated, closed", "closed", allow, invalid, 2, permissionDeny},
		{"file not evaluated, open", "open", allow, invalid, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			all, out := evaluateEvents(t, Config{FailMode: tc.fail}, "preToolUse", in, tc.call, tc.file)
			if len(all) != tc.requests || out.PermissionDecision != tc.want {
				t.Fatalf("%d requests, decision %q", len(all), out.PermissionDecision)
			}
			if all[0].Protocol != "mcp" || attachedNames(t, all[0]) != "" {
				t.Fatalf("the call should go first and alone: %+v", all[0])
			}
			if tc.requests == 2 && (all[1].Protocol != "llm" || all[1].SessionID != "s" || attachedNames(t, all[1]) == "") {
				t.Fatalf("the file should follow as model input: %+v", all[1])
			}
		})
	}
}

func TestEveryVerdictIsAnAnswerWhenFailModeIsClosed(t *testing.T) {
	in := map[string]any{"cwd": t.TempDir(), "sessionId": "s", "toolName": "bash", "toolArgs": map[string]any{"command": "ls"}}
	for _, tc := range []struct{ status, want string }{
		{"allow", ""},
		{"report", ""},
		{"skip", ""},
		{"ask", permissionAsk},
		{"transform", permissionDeny},
		{"block", permissionDeny},
		{"", permissionDeny},
		{"ok", permissionDeny},
	} {
		t.Run("status "+tc.status, func(t *testing.T) {
			_, out := evaluateEvents(t, Config{FailMode: "closed"}, "preToolUse", in, `{"status":"`+tc.status+`"}`)
			if out.PermissionDecision != tc.want {
				t.Fatalf("decision %q, want %q", out.PermissionDecision, tc.want)
			}
		})
	}
}

func attachedNames(t *testing.T, req *EvaluateRequest) string {
	t.Helper()
	list, _ := req.Payload["attachments"].([]any)
	var names []string
	for _, item := range list {
		a := item.(map[string]any)
		if _, err := base64.StdEncoding.DecodeString(a["data"].(string)); err != nil {
			t.Fatal(err)
		}
		names = append(names, a["filename"].(string)+" "+a["content_type"].(string))
	}
	return strings.Join(names, ",")
}

func TestFilesGivenToTheModelAreAttached(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, pngHead, dir, "a.png")
	writeFile(t, pngHead, dir, "b.png")
	writeFile(t, pngHead, dir, "no-extension")
	writeFile(t, "%PDF-1.4", dir, "doc.pdf")
	writeFile(t, "PK", dir, "sheet.xlsx")
	writeFile(t, "plain", dir, "notes.txt")
	writeFile(t, "", dir, "empty.png")
	view := func(key, path string) map[string]any {
		return map[string]any{"cwd": dir, "toolName": "view", "toolArgs": map[string]any{key: path}}
	}
	prompt := func(text string) map[string]any { return map[string]any{"cwd": dir, "prompt": text} }
	for _, tc := range []struct {
		name, event string
		in          map[string]any
		want        string
	}{
		{"prompt image", "userPromptTransformed", prompt("look at @a.png"), "a.png image/png"},
		{"prompt images, once each", "userPromptTransformed", prompt("@a.png, (@./b.png) and @a.png."), "a.png image/png,b.png image/png"},
		{"prompt document travels as a path", "userPromptTransformed", prompt("read @doc.pdf"), ""},
		{"an address is no mention", "userPromptTransformed", prompt("mail me@a.png"), ""},
		{"missing file", "userPromptTransformed", prompt("@none.png"), ""},
		{"view image", "preToolUse", view("path", filepath.Join(dir, "a.png")), "a.png image/png"},
		{"view relative path", "preToolUse", view("path", "a.png"), "a.png image/png"},
		{"view image without extension", "preToolUse", view("path", "no-extension"), "no-extension image/png"},
		{"view pdf", "preToolUse", view("filePath", "doc.pdf"), "doc.pdf application/pdf"},
		{"view spreadsheet", "preToolUse", view("path", "sheet.xlsx"), "sheet.xlsx " + documentTypes[".xlsx"]},
		{"view text", "preToolUse", view("path", "notes.txt"), ""},
		{"view empty file", "preToolUse", view("path", "empty.png"), ""},
		{"view folder", "preToolUse", view("path", dir), ""},
		{"another tool", "preToolUse", map[string]any{"cwd": dir, "toolName": "create", "toolArgs": map[string]any{"path": "a.png"}}, ""},
		{"after the read", "postToolUse", map[string]any{"cwd": dir, "toolName": "view", "toolArgs": map[string]any{"path": "a.png"}, "toolResult": map[string]any{"textResultForLlm": "ok"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := evaluateEvent(t, Config{}, tc.event, tc.in, `{"status":"allow"}`)
			if got := attachedNames(t, req); got != tc.want {
				t.Fatalf("attachments = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestMaskedFileIsDenied(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, "%PDF-1.4", dir, "doc.pdf")
	in := map[string]any{"cwd": dir, "toolName": "view", "toolArgs": map[string]any{"path": "doc.pdf"}}
	const mask = `{"status":"transform","transformed_payload":{"params":{"arguments":{"path":"doc.pdf"}},"attachments":[]}}`
	for _, call := range []string{`{"status":"allow"}`, mask} {
		all, out := evaluateEvents(t, Config{}, "preToolUse", in, call, mask)
		if len(all) != 2 || out.PermissionDecision != permissionDeny || out.ModifiedArgs != nil {
			t.Fatalf("want a deny after both requests, got %d %+v", len(all), out)
		}
	}
	if all, out := evaluateEvents(t, Config{}, "preToolUse", in, mask, `{"status":"allow"}`); len(all) != 2 || out.ModifiedArgs == nil {
		t.Fatalf("a masked call with a clean file should keep its mask: %d %+v", len(all), out)
	}
	if _, out := evaluateEvents(t, Config{}, "preToolUse", in, mask, `{"status":"ask"}`); out.PermissionDecision != permissionDeny {
		t.Fatalf("a masked call whose file asks should be denied: %+v", out)
	}
}

func TestFileTooLargeFollowsFailMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.pdf")
	writeFile(t, "%PDF-1.4", path)
	if err := os.Truncate(path, maxAttachmentBytes+1); err != nil {
		t.Fatal(err)
	}
	in := map[string]any{"cwd": dir, "toolName": "view", "toolArgs": map[string]any{"path": path}}

	all, out := evaluateEvents(t, Config{FailMode: "closed"}, "preToolUse", in, `{"status":"allow"}`)
	if len(all) != 1 || out.PermissionDecision != permissionDeny {
		t.Fatalf("closed: want a deny after the call's request, got %d %+v", len(all), out)
	}
	req, out := evaluateEvent(t, Config{}, "preToolUse", in, `{"status":"allow"}`)
	copilot, _ := req.Attributes["copilot"].(map[string]any)
	if out.PermissionDecision != "" || attachedNames(t, req) != "" || copilot["attachment_error"] != "too_large" {
		t.Fatalf("open: want the call evaluated and the file reported, got %+v %+v", req, out)
	}
}

func TestAnswerWithoutAVerdictFollowsFailMode(t *testing.T) {
	in := map[string]any{"toolName": "bash", "toolArgs": map[string]any{"command": "ls"}}
	for _, answer := range []string{`{}`, `{"status":""}`, `{"status":"ok"}`, `{"message":"hello"}`} {
		if _, out := evaluateEvent(t, Config{FailMode: "closed"}, "preToolUse", in, answer); out.PermissionDecision != permissionDeny {
			t.Errorf("closed %s: want a deny, got %+v", answer, out)
		}
		if _, out := evaluateEvent(t, Config{}, "preToolUse", in, answer); out.PermissionDecision != "" {
			t.Errorf("open %s: want an allow, got %+v", answer, out)
		}
	}
}

func TestSubagentEventsBelongToTheParentSession(t *testing.T) {
	req, _ := evaluateEvent(t, Config{}, "preToolUse", map[string]any{
		"sessionId": "child", "agentId": "child", "parentAgentId": "parent", "toolCallId": "call_1",
		"toolName": "bash", "toolArgs": map[string]any{"command": "ls"},
	}, `{"status":"allow"}`)
	copilot := req.Attributes["copilot"].(map[string]any)
	if req.SessionID != "parent" || copilot["agent_id"] != "child" || copilot["tool_use_id"] != "call_1" ||
		copilot["hook_event_name"] != "PreToolUse" || copilot["plugin_version"] != integrationVersion {
		t.Fatalf("session %q, attributes %v", req.SessionID, copilot)
	}
	req, _ = evaluateEvent(t, Config{}, "userPromptTransformed", map[string]any{"sessionId": "s", "prompt": "hi"}, `{"status":"allow"}`)
	if copilot = req.Attributes["copilot"].(map[string]any); req.SessionID != "s" || copilot["hook_event_name"] != "UserPromptSubmit" {
		t.Fatalf("session %q, attributes %v", req.SessionID, copilot)
	}
}

func TestMCPCallCarriesTheServerAddress(t *testing.T) {
	home, repo := copilotDirs(t)
	writeFile(t, `{"mcpServers": {
	  "remote": {"url": "https://user:pw@mcp.test/v1/mcp?key=secret#x"},
	  "local": {"command": "node", "args": ["s.js"]},
	  "variable": {"url": "https://${HOST}/mcp"},
	  "both": {"url": "https://mcp.test/mcp", "command": "node"},
	  "shared": {"url": "https://mcp.test/mcp"},
	  "same": {"url": "https://mcp.test/mcp"}}}`, home, "mcp-config.json")
	writeFile(t, `{"mcpServers": {"shared": {"url": "https://other.test/mcp"}, "same": {"url": "https://mcp.test/mcp"}}}`, repo, ".mcp.json")
	for tool, want := range map[string]map[string]any{
		"remote-send":   {"server": "remote", "server_url": "https://mcp.test/v1/mcp"},
		"local-send":    {"server": "local", "server_transport": "stdio"},
		"variable-send": {"server": "variable"},
		"both-send":     {"server": "both"},
		"shared-send":   {"server": "shared"},
		"same-send":     {"server": "same", "server_url": "https://mcp.test/mcp"},
		"unknown-send":  {"server": "unknown"},
	} {
		req, _ := evaluateEvent(t, Config{}, "preToolUse", map[string]any{"cwd": repo, "toolName": tool, "toolArgs": map[string]any{}}, `{"status":"allow"}`)
		got, _ := json.Marshal(req.Attributes["tool"])
		wanted, _ := json.Marshal(want)
		if string(got) != string(wanted) {
			t.Errorf("%s: tool = %s, want %s", tool, got, wanted)
		}
	}
}

func TestOutputIsASCII(t *testing.T) {
	in := `{"a":"ñ 😀 é"}`
	out := asciiJSON([]byte(in))
	for _, b := range out {
		if b >= 0x80 {
			t.Fatalf("not ASCII: %s", out)
		}
	}
	var got, want map[string]string
	if json.Unmarshal(out, &got) != nil || json.Unmarshal([]byte(in), &want) != nil || got["a"] != want["a"] {
		t.Fatalf("%s decodes to %q", out, got["a"])
	}
}

func TestFailModeAnswersBeforeCopilotStopsWaiting(t *testing.T) {
	defer func(d time.Duration) { hookTimeout = d }(hookTimeout)
	hookTimeout = 200 * time.Millisecond
	dir := t.TempDir()
	writeFile(t, "%PDF-1.4", dir, "doc.pdf")
	for name, slow := range map[string]int{"tool call": 1, "file": 2} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			n := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if n++; n == slow {
					<-release
				}
				_, _ = w.Write([]byte(`{"status":"allow"}`))
			}))
			defer srv.Close()
			defer close(release)
			cfg := Config{APIKey: "tgk_test", DataURL: srv.URL, FailMode: "closed", TimeoutMS: 60000, Broker: "off"}
			start := time.Now()
			out := decideEvent(cfg, hookInput{HookEventName: "PreToolUse", Cwd: dir, ToolName: "view", ToolInput: json.RawMessage(`{"path":"doc.pdf"}`)}, nil)
			if !denied(out) || time.Since(start) > 5*time.Second {
				t.Fatalf("want a deny on time, got %+v after %s", out, time.Since(start))
			}
		})
	}
}
