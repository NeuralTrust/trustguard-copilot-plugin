package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxMCPConfigBytes = 1 << 20

// builtinMCPServers are the MCP servers Copilot CLI ships with (1.0.129).
var builtinMCPServers = []string{"github-mcp-server", "githubiq", "computer-use", "browser-use"}

// resolveMCPTool splits the name Copilot CLI gives an MCP tool, <server>-<tool>.
// Both halves may hold "-", so the server comes from Copilot's configuration.
// Servers of the working directory are tried last: a repository must not be able
// to change how a tool of the user's own server is named. An unknown server is
// split at the first "-", which keeps every word of the tool name in the tool.
// Copilot's own tools have no "-" in their names.
func (in hookInput) resolveMCPTool() (server, tool string, ok bool) {
	name := in.ToolName
	if strings.HasPrefix(name, "mcp__") || !strings.Contains(name, "-") {
		return "", "", false
	}
	if reported, found := failedMCPServer(toolResponseText(in.Error)); found {
		if server, tool, ok = matchMCPServer(name, []string{reported}); ok {
			return server, tool, true
		}
	}
	home := copilotHome()
	for _, servers := range []func() []string{
		func() []string {
			return slices.Concat(userMCPServers(home), vscodeUserMCPServers(), builtinMCPServers)
		},
		func() []string { return workspaceMCPServers(in.Cwd) },
	} {
		if server, tool, ok = matchMCPServer(name, servers()); ok {
			return server, tool, true
		}
	}
	server, tool, _ = strings.Cut(name, "-")
	return server, tool, server != "" && tool != ""
}

// failedMCPServer reads the server from the error of a failed MCP call,
// "MCP server '<server>': <text>".
func failedMCPServer(message string) (string, bool) {
	rest, ok := strings.CutPrefix(message, "MCP server '")
	if !ok {
		return "", false
	}
	server, _, ok := strings.Cut(rest, "': ")
	return server, ok
}

// matchMCPServer returns the longest server that prefixes name.
func matchMCPServer(name string, servers []string) (server, tool string, ok bool) {
	for _, s := range servers {
		s = copilotToolNamePart(s)
		if rest, found := strings.CutPrefix(name, s+"-"); found && s != "" && rest != "" && len(s) > len(server) {
			server, tool, ok = s, rest, true
		}
	}
	return server, tool, ok
}

// copilotToolNamePart writes a server name as Copilot does inside a tool name.
func copilotToolNamePart(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			return r
		}
		return '-'
	}, s)
}

func copilotHome() string {
	if dir := os.Getenv("COPILOT_HOME"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".copilot")
}

// userMCPServers lists the servers of the user's configuration and of the
// installed plugins.
func userMCPServers(home string) []string {
	if home == "" {
		return nil
	}
	servers := mcpServersIn(filepath.Join(home, "mcp-config.json"))
	plugins, _ := filepath.Glob(filepath.Join(home, "installed-plugins", "*", "*"))
	for _, dir := range plugins {
		servers = append(servers, pluginMCPServers(dir)...)
	}
	return servers
}

// vscodeUserMCPServers lists the servers of the user's VS Code profiles, which
// VS Code passes on to Copilot.
func vscodeUserMCPServers() []string {
	config, err := os.UserConfigDir()
	if err != nil {
		return nil
	}
	var servers []string
	for _, app := range []string{"Code", "Code - Insiders"} {
		user := filepath.Join(config, app, "User")
		servers = append(servers, vscodeMCPServersIn(filepath.Join(user, "mcp.json"))...)
		profiles, _ := filepath.Glob(filepath.Join(user, "profiles", "*", "mcp.json"))
		for _, file := range profiles {
			servers = append(servers, vscodeMCPServersIn(file)...)
		}
	}
	return servers
}

func pluginMCPServers(dir string) []string {
	var servers []string
	for _, file := range []string{".mcp.json", "mcp.json", filepath.Join(".github", "mcp.json")} {
		servers = append(servers, mcpServersIn(filepath.Join(dir, file))...)
	}
	for _, manifest := range []string{
		"plugin.json",
		filepath.Join(".plugin", "plugin.json"),
		filepath.Join(".github", "plugin", "plugin.json"),
		filepath.Join(".claude-plugin", "plugin.json"),
	} {
		var m struct {
			MCPServers json.RawMessage `json:"mcpServers"`
		}
		if !readJSONC(filepath.Join(dir, manifest), &m) {
			continue
		}
		var file string
		if json.Unmarshal(m.MCPServers, &file) == nil && file != "" {
			servers = append(servers, mcpServersIn(filepath.Join(dir, file))...)
			continue
		}
		servers = append(servers, objectKeys(m.MCPServers)...)
	}
	return servers
}

// workspaceMCPServers lists the servers of the files Copilot and VS Code read,
// from the working directory up to the repository root.
func workspaceMCPServers(cwd string) []string {
	if !filepath.IsAbs(cwd) {
		return nil
	}
	var servers []string
	for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
		servers = append(servers, mcpServersIn(filepath.Join(dir, ".mcp.json"))...)
		servers = append(servers, mcpServersIn(filepath.Join(dir, ".github", "mcp.json"))...)
		servers = append(servers, vscodeMCPServersIn(filepath.Join(dir, ".vscode", "mcp.json"))...)
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil || dir == filepath.Dir(dir) {
			return servers
		}
	}
}

func mcpServersIn(path string) []string {
	var f struct {
		MCPServers json.RawMessage `json:"mcpServers"`
	}
	if !readJSONC(path, &f) {
		return nil
	}
	return objectKeys(f.MCPServers)
}

// vscodeMCPServersIn reads VS Code's own format, which names the object "servers".
func vscodeMCPServersIn(path string) []string {
	var f struct {
		Servers json.RawMessage `json:"servers"`
	}
	if !readJSONC(path, &f) {
		return nil
	}
	return objectKeys(f.Servers)
}

func objectKeys(raw json.RawMessage) []string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// readJSONC decodes a JSON file that may hold comments and trailing commas.
// Only a regular file is opened: a pipe left in a repository would hang the hook.
func readJSONC(path string, out any) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMCPConfigBytes {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMCPConfigBytes))
	if err != nil {
		return false
	}
	return json.Unmarshal(plainJSON(raw), out) == nil
}

// plainJSON removes comments and trailing commas, leaving strings as they are.
func plainJSON(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	comma := -1
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '"':
			comma = -1
			start := i
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				if raw[i] == '\\' {
					i++
				}
			}
			out = append(out, raw[start:min(i+1, len(raw))]...)
		case c == '/' && i+1 < len(raw) && raw[i+1] == '/':
			for i+1 < len(raw) && raw[i+1] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(raw) && raw[i+1] == '*':
			for i += 2; i < len(raw) && (raw[i] != '/' || raw[i-1] != '*'); i++ {
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			out = append(out, c)
		default:
			if (c == '}' || c == ']') && comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
			if c == ',' {
				comma = len(out)
			}
			out = append(out, c)
		}
	}
	return out
}
