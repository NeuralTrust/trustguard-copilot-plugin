package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	assetEvent     = "session.binary_asset"
	userEvent      = "user.message"
	turnEndEvent   = "assistant.turn_end"
	hookStartEvent = "hook.start"

	sessionLogPoll = 10 * time.Millisecond
)

// sessionLogWait bounds the wait for Copilot to write the event to the session
// log, which takes about 60 ms. A variable so tests can shorten it.
var sessionLogWait = 1500 * time.Millisecond

var errAttachmentUnreadable = errors.New("attached file cannot be read")

// attachedNotices are the runtime reminders Copilot adds to a prompt that
// carries files.
var attachedNotices = []string{
	"The user mentioned images and they have been attached to this message",
	"The user included native document attachments in this message",
}

type sessionLogEntry struct {
	Type string `json:"type"`
	Data struct {
		HookType string `json:"hookType"`
		Input    struct {
			Timestamp json.RawMessage `json:"timestamp"`
		} `json:"input"`
		MIMEType string `json:"mimeType"`
		Data     string `json:"data"`
	} `json:"data"`
}

// promptFiles lists the files Copilot sends the model with this prompt. The
// event does not name them, but every client writes them to the session log
// right before it runs the hook. A file the session already has is not written
// again, so earlier lists those. ok is false when the log does not show this
// event in time.
func (in hookInput) promptFiles() (files, earlier []attachment, ok bool) {
	home := copilotHome()
	if home == "" || len(in.Timestamp) == 0 || in.SessionID == "" || in.SessionID != filepath.Base(in.SessionID) || !filepath.IsLocal(in.SessionID) {
		return nil, nil, false
	}
	f, err := os.Open(filepath.Join(home, "session-state", in.SessionID, "events.jsonl"))
	if err != nil {
		return nil, nil, false
	}
	defer f.Close()

	reader := bufio.NewReaderSize(f, 64<<10)
	deadline := time.Now().Add(sessionLogWait)
	var line []byte
	for {
		chunk, err := reader.ReadBytes('\n')
		line = append(line, chunk...)
		if errors.Is(err, io.EOF) {
			if time.Now().After(deadline) {
				return nil, nil, false
			}
			time.Sleep(sessionLogPoll)
			continue
		}
		if err != nil {
			return nil, nil, false
		}
		entry, relevant := parseSessionLogEntry(line)
		line = line[:0]
		if !relevant {
			continue
		}
		switch entry.Type {
		case userEvent, turnEndEvent:
			earlier = append(earlier, files...)
			files = nil
		case assetEvent:
			if a, ok := entry.attachment(); ok {
				files = append(files, a)
			}
		case hookStartEvent:
			if entry.Data.HookType == "userPromptTransformed" && bytes.Equal(entry.Data.Input.Timestamp, in.Timestamp) {
				return files, earlier, true
			}
		}
	}
}

// parseSessionLogEntry skips the lines of other events before decoding them:
// a session log can hold many megabytes.
func parseSessionLogEntry(line []byte) (sessionLogEntry, bool) {
	var entry sessionLogEntry
	for _, name := range []string{assetEvent, userEvent, turnEndEvent, hookStartEvent} {
		if bytes.Contains(line, []byte(`"`+name+`"`)) {
			return entry, json.Unmarshal(line, &entry) == nil
		}
	}
	return entry, false
}

// attachment is the file of an asset event, or false for a type whose text the
// prompt already shows.
func (e sessionLogEntry) attachment() (attachment, bool) {
	data, err := base64.StdEncoding.DecodeString(e.Data.Data)
	if err != nil || len(data) == 0 {
		return attachment{err: errAttachmentUnreadable}, true
	}
	contentType := e.Data.MIMEType
	if !isDocumentType(contentType) {
		contentType = sniffDocumentType(data)
	}
	return attachment{
		path:        "attachment" + documentExtension(contentType),
		contentType: contentType,
		size:        int64(len(data)),
		data:        data,
	}, contentType != ""
}

func isDocumentType(contentType string) bool { return documentExtension(contentType) != "" }

func documentExtension(contentType string) string {
	if name, ok := strings.CutPrefix(contentType, "image/"); ok {
		return "." + name
	}
	for extension, known := range documentTypes {
		if known == contentType {
			return extension
		}
	}
	return ""
}

func (in hookInput) saysFilesAttached() bool {
	for _, notice := range attachedNotices {
		if strings.Contains(in.TransformedPrompt, notice) || strings.Contains(in.TransformedPromptSnake, notice) {
			return true
		}
	}
	return false
}
