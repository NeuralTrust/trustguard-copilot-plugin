package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const imagesNotice = "<system_reminder>\nThe user mentioned images and they have been attached to this message in the order they were mentioned.\n</system_reminder>"

func logLine(t *testing.T, event string, data map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": event, "data": data})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func assetLine(t *testing.T, contentType, data string) string {
	t.Helper()
	return logLine(t, "session.binary_asset", map[string]any{
		"mimeType": contentType, "data": base64.StdEncoding.EncodeToString([]byte(data)),
	})
}

func promptLine(t *testing.T, timestamp int) string {
	t.Helper()
	return logLine(t, "hook.start", map[string]any{
		"hookType": "userPromptTransformed", "input": map[string]any{"timestamp": timestamp},
	})
}

func shortSessionLogWait(t *testing.T, wait time.Duration) {
	t.Helper()
	before := sessionLogWait
	sessionLogWait = wait
	t.Cleanup(func() { sessionLogWait = before })
}

func TestFilesSentWithAPromptAreAttached(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPILOT_HOME", home)
	shortSessionLogWait(t, 50*time.Millisecond)
	png, pdf := assetLine(t, "image/png", pngHead), assetLine(t, "application/pdf", "%PDF-1.4")
	now := promptLine(t, 7)
	for _, tc := range []struct{ name, log, prompt, want string }{
		{"image", png + now, "what is this?", "attachment.png image/png"},
		{"document", pdf + now, "what is this?", "attachment.pdf application/pdf"},
		{"several", png + pdf + now, "compare", "attachment.png image/png,attachment.pdf application/pdf"},
		{"type read from the content", assetLine(t, "application/octet-stream", "%PDF-1.4") + now, "read", "attachment.pdf application/pdf"},
		{"no message", png + now, "", "attachment.png image/png"},
		{"other types", assetLine(t, "audio/wav", "RIFF") + now, "listen", ""},
		{"no files", now, "hello", ""},
		{"files of the last prompt", png + promptLine(t, 6) + logLine(t, "user.message", nil) + now, "thanks", ""},
		{"files a tool read", png + logLine(t, "assistant.turn_end", nil) + now, "thanks", ""},
		{"unrelated lines", "not json\n" + logLine(t, "assistant.message", map[string]any{"content": "session.binary_asset"}) + png + now, "look", "attachment.png image/png"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, tc.log, home, "session-state", "s", "events.jsonl")
			in := map[string]any{"sessionId": "s", "timestamp": 7, "prompt": tc.prompt, "transformedPrompt": tc.prompt}
			req, out := evaluateEvent(t, Config{FailMode: "closed"}, "userPromptTransformed", in, `{"status":"block"}`)
			if req == nil || attachedNames(t, req) != tc.want {
				t.Fatalf("request %+v, want files %q", req, tc.want)
			}
			notice := blockedPromptNotice
			if tc.want != "" {
				notice = blockedFilesNotice
			}
			if out.ModifiedTransformedPrompt != notice {
				t.Fatalf("output %+v", out)
			}
		})
	}
}

func TestSessionLogWrittenAfterTheHookStarts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPILOT_HOME", home)
	path := filepath.Join(home, "session-state", "s", "events.jsonl")
	writeFile(t, logLine(t, "session.start", nil), home, "session-state", "s", "events.jsonl")
	text := assetLine(t, "image/png", pngHead) + promptLine(t, 7)
	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		for _, part := range []string{text[:40], text[40:]} {
			time.Sleep(30 * time.Millisecond)
			if _, err = f.WriteString(part); err != nil {
				break
			}
		}
		done <- err
	}()
	req, _ := evaluateEvent(t, Config{}, "userPromptTransformed", map[string]any{
		"sessionId": "s", "timestamp": 7, "prompt": "look", "transformedPrompt": "look",
	}, `{"status":"allow"}`)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := attachedNames(t, req); got != "attachment.png image/png" {
		t.Fatalf("files %q", got)
	}
}

func TestUnknownFilesFollowTheFailMode(t *testing.T) {
	home := t.TempDir()
	t.Setenv("COPILOT_HOME", home)
	shortSessionLogWait(t, 20*time.Millisecond)
	writeFile(t, pngHead, home, "a.png")
	broken := logLine(t, "session.binary_asset", map[string]any{"mimeType": "image/png"}) + promptLine(t, 7)
	for _, tc := range []struct {
		name, log, session, prompt, notice, fail string
		blocked                                  bool
		files                                    string
	}{
		{"not in the log, closed", "", "s", "look", imagesNotice, "closed", true, ""},
		{"not in the log, open", "", "s", "look", imagesNotice, "open", false, ""},
		{"no content, closed", broken, "s", "look", imagesNotice, "closed", true, ""},
		{"log without the file, closed", promptLine(t, 7), "s", "look", imagesNotice, "closed", true, ""},
		{"file the session already has", assetLine(t, "image/png", pngHead) + logLine(t, "user.message", nil) + promptLine(t, 7), "s", "look", imagesNotice, "closed", false, "attachment.png image/png"},
		{"log without the file, image mentioned", promptLine(t, 7), "s", "look at @a.png", imagesNotice, "closed", false, "a.png image/png"},
		{"no log, closed", "", "other", "look", imagesNotice, "closed", true, ""},
		{"session outside the directory", "", "../s", "look", imagesNotice, "closed", true, ""},
		{"no log, image mentioned", "", "other", "look at @a.png", imagesNotice, "closed", false, "a.png image/png"},
		{"no log, no files", "", "other", "look", "", "closed", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, tc.log, home, "session-state", "s", "events.jsonl")
			req, out := evaluateEvent(t, Config{FailMode: tc.fail}, "userPromptTransformed", map[string]any{
				"sessionId": tc.session, "cwd": home, "timestamp": 7, "prompt": tc.prompt, "transformedPrompt": tc.prompt + tc.notice,
			}, `{"status":"allow"}`)
			if blocked := out.ModifiedTransformedPrompt == blockedFilesNotice; blocked != tc.blocked {
				t.Fatalf("blocked %v, output %+v", blocked, out)
			}
			if tc.blocked {
				return
			}
			if got := attachedNames(t, req); got != tc.files {
				t.Fatalf("files %q, want %q", got, tc.files)
			}
			copilot, _ := req.Attributes["copilot"].(map[string]any)
			if reported := copilot["attachment_error"] == "unreadable"; reported != (tc.fail == "open") {
				t.Fatalf("attributes %v", copilot)
			}
		})
	}
}
