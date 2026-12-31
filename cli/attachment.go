package main

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// maxAttachmentBytes keeps a request with a file in base64 under TrustGuard's 10 MiB body limit.
	maxAttachmentBytes = 7 << 20
	// maxBrokerAttachmentBytes does the same for the TrustSensor broker's 4 MiB request limit.
	maxBrokerAttachmentBytes = 2800 << 10
	// attachmentTimeout leaves time to read a document's text, below the 30 s Copilot gives a hook.
	attachmentTimeout = 20 * time.Second

	maxPromptImages = 8
)

// hookTimeout bounds everything one event evaluates, whatever timeout_ms says:
// the fail mode must answer within the 30 s Copilot gives a hook. A variable so
// tests can shorten it.
var hookTimeout = 26 * time.Second

var errAttachmentTooLarge = errors.New("file is too large to be inspected")

// documentTypes are the files whose text the raw bytes do not show. A text
// file needs no attachment: the result of the tool that reads it is evaluated.
var documentTypes = map[string]string{
	".pdf":  "application/pdf",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".doc":  "application/msword",
	".xls":  "application/vnd.ms-excel",
	".ppt":  "application/vnd.ms-powerpoint",
	".tif":  "image/tiff",
	".tiff": "image/tiff",
}

// attachment is a file an event gives the model.
type attachment struct {
	path        string
	contentType string
	size        int64
	// data is the content when the session log has it; otherwise path is read.
	data []byte
	// err is why the content of a file the model receives is unknown.
	err error
}

// promptMention is a file named with @ in a prompt, at the start of a word.
var promptMention = regexp.MustCompile(`(?:^|[\s("'\x60])@([^\s"'\x60]+)`)

// attachments lists the files the event is about to give the model. The
// session log has the ones sent with a prompt. Without it, only the images the
// prompt mentions are known: every other mentioned file travels as a path and
// is read later with a tool, which has its own event.
func (in hookInput) attachments() []attachment {
	var files []attachment
	switch in.HookEventName {
	case "UserPromptSubmit", "UserPromptTransformed":
		var earlier []attachment
		if in.HookEventName == "UserPromptTransformed" {
			sent, before, ok := in.promptFiles()
			if ok && (len(sent) > 0 || !in.saysFilesAttached()) {
				return sent
			}
			earlier = before
		}
		seen := map[string]bool{}
		for _, m := range promptMention.FindAllStringSubmatch(in.userAuthoredPrompt(), -1) {
			for _, name := range []string{m[1], strings.TrimRight(m[1], ".,;:!?)]}")} {
				a, ok := in.localFile(name)
				if !ok || seen[a.path] || !strings.HasPrefix(a.contentType, "image/") {
					continue
				}
				seen[a.path] = true
				files = append(files, a)
				break
			}
			if len(files) == maxPromptImages {
				break
			}
		}
		switch {
		case len(files) > 0 || !in.saysFilesAttached():
		case len(earlier) > 0:
			files = earlier
		default:
			files = append(files, attachment{err: errAttachmentUnreadable})
		}
	case "PreToolUse":
		switch in.ToolName {
		case "view", "read", "Read", "read_file", "view_image":
		default:
			return nil
		}
		args, _ := decodeToolArguments(in.ToolInput).(map[string]any)
		for _, key := range []string{"path", "filePath", "file_path"} {
			if name, _ := args[key].(string); name != "" {
				if a, ok := in.localFile(name); ok {
					files = append(files, a)
				}
				break
			}
		}
	}
	return files
}

// localFile resolves name as Copilot does and reports whether it is an image
// or a document. Only a regular file is opened: a pipe would hang the hook.
func (in hookInput) localFile(name string) (attachment, bool) {
	if rest, ok := strings.CutPrefix(name, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return attachment{}, false
		}
		name = filepath.Join(home, rest)
	}
	if !filepath.IsAbs(name) {
		if !filepath.IsAbs(in.Cwd) {
			return attachment{}, false
		}
		name = filepath.Join(in.Cwd, name)
	}
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return attachment{}, false
	}
	contentType := documentTypes[strings.ToLower(filepath.Ext(name))]
	if contentType == "" {
		contentType = sniffDocument(name)
	}
	return attachment{path: filepath.Clean(name), contentType: contentType, size: info.Size()}, contentType != ""
}

// sniffDocument reads the type of a file from its first bytes, so a misleading
// or missing extension changes nothing.
func sniffDocument(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	return sniffDocumentType(head[:n])
}

func sniffDocumentType(head []byte) string {
	contentType := http.DetectContentType(head)
	if contentType == "application/pdf" || strings.HasPrefix(contentType, "image/") {
		return contentType
	}
	return ""
}

// attachmentPayload is payload.attachments for files, or errAttachmentTooLarge
// when they do not fit in one request of limit bytes.
func attachmentPayload(files []attachment, limit int64) ([]any, error) {
	var total int64
	for _, a := range files {
		if a.err != nil {
			return nil, a.err
		}
		if total += a.size; total > limit {
			return nil, errAttachmentTooLarge
		}
	}
	out := make([]any, 0, len(files))
	for _, a := range files {
		data := a.data
		if data == nil {
			var err error
			if data, err = readAtMost(a.path, limit); err != nil {
				return nil, err
			}
		}
		out = append(out, map[string]any{
			"filename":     filepath.Base(a.path),
			"content_type": a.contentType,
			"data":         base64.StdEncoding.EncodeToString(data),
		})
	}
	return out, nil
}

func readAtMost(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errAttachmentTooLarge
	}
	return data, err
}
