package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// ServerConfig represents a normalized MCP server entry parsed from a client config file
// (Claude Desktop, Cursor, VS Code, Windsurf, or generic mcpServers JSON).
type ServerConfig struct {
	Name      string            `json:"name"`
	Transport string            `json:"transport"` // "stdio" or "http"
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Disabled  bool              `json:"disabled,omitempty"`
	// Optional inline tool definitions (supported for offline snapshot/CI scanning).
	Tools []Tool `json:"tools,omitempty"`
}

type rawServerEntry struct {
	Type      string            `json:"type,omitempty"`
	Transport string            `json:"transport,omitempty"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	ServerURL string            `json:"serverUrl,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Disabled  bool              `json:"disabled,omitempty"`
	Tools     []Tool            `json:"tools,omitempty"`
}

type rawConfigFile struct {
	MCPServers map[string]rawServerEntry `json:"mcpServers"`
	Servers    map[string]rawServerEntry `json:"servers"`
	MCP        *struct {
		Servers map[string]rawServerEntry `json:"servers"`
	} `json:"mcp,omitempty"`
}

// ParseConfigFile reads an MCP client configuration JSON file and returns normalized ServerConfigs.
func ParseConfigFile(path string) ([]ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return ParseConfigBytes(data)
}

// ParseConfigBytes parses JSON bytes from Claude Desktop, Cursor, VS Code, or generic MCP configs.
func ParseConfigBytes(data []byte) ([]ServerConfig, error) {
	var raw rawConfigFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse mcp config json: %w", err)
	}

	entries := raw.MCPServers
	if len(entries) == 0 && len(raw.Servers) > 0 {
		entries = raw.Servers
	}
	if len(entries) == 0 && raw.MCP != nil && len(raw.MCP.Servers) > 0 {
		entries = raw.MCP.Servers
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("no mcpServers or servers map found in config")
	}

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]ServerConfig, 0, len(names))
	for _, name := range names {
		e := entries[name]
		url := e.URL
		if url == "" {
			url = e.ServerURL
		}
		transport := e.Transport
		if transport == "" {
			transport = e.Type
		}
		if transport == "" {
			if url != "" {
				transport = "http"
			} else {
				transport = "stdio"
			}
		}
		out = append(out, ServerConfig{
			Name:      name,
			Transport: transport,
			Command:   e.Command,
			Args:      e.Args,
			Env:       e.Env,
			URL:       url,
			Headers:   e.Headers,
			Disabled:  e.Disabled,
			Tools:     e.Tools,
		})
	}
	return out, nil
}

// DiscoverDefaultConfigs checks common local paths for MCP client configurations
// (Cursor, VS Code, Claude Desktop, Claude Code, Windsurf, and project .mcp.json).
func DiscoverDefaultConfigs() []string {
	candidates := []string{
		filepath.Join(".", ".cursor", "mcp.json"),
		filepath.Join(".", ".vscode", "mcp.json"),
		filepath.Join(".", ".mcp.json"),
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".claude.json"),
			filepath.Join(home, ".claude", "settings.json"),
			filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
			filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
			filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		)
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		candidates = append(candidates, filepath.Join(appData, "Claude", "claude_desktop_config.json"))
	}

	seen := make(map[string]bool)
	var found []string
	for _, p := range candidates {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if seen[abs] {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			seen[abs] = true
			found = append(found, p)
		}
	}
	return found
}

