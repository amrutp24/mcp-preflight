package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/amrutp24/mcp-preflight/internal/mcp"
)

// SchemaVersion is the mcp.lock.json format version.
const SchemaVersion = 1

// Lockfile pins approved tool definitions for one or more MCP servers to detect rug pulls.
type Lockfile struct {
	Version   int                     `json:"version"`
	Generated time.Time               `json:"generated_at"`
	Servers   map[string]ServerLock   `json:"servers"`
}

// ServerLock stores the pinned hashes for a single MCP server.
type ServerLock struct {
	Transport  string              `json:"transport,omitempty"`
	Target     string              `json:"target,omitempty"`
	ServerHash string              `json:"server_hash"`
	Tools      map[string]ToolLock `json:"tools"`
}

// ToolLock stores canonical SHA-256 digests of an approved MCP tool.
type ToolLock struct {
	Name            string `json:"name"`
	ToolHash        string `json:"tool_hash"`
	DescriptionHash string `json:"description_hash"`
	SchemaHash      string `json:"schema_hash"`
	Description     string `json:"description,omitempty"`
}

// ChangeKind classifies how a live tool diverged from the lockfile.
type ChangeKind string

const (
	ChangeAdded              ChangeKind = "ADDED"
	ChangeRemoved            ChangeKind = "REMOVED"
	ChangeDescriptionChanged ChangeKind = "DESCRIPTION_CHANGED"
	ChangeSchemaChanged      ChangeKind = "SCHEMA_CHANGED"
	ChangeMetadataChanged    ChangeKind = "METADATA_CHANGED"
)

// ToolChange describes a single divergence detected during lockfile verification.
type ToolChange struct {
	Server         string     `json:"server"`
	Tool           string     `json:"tool"`
	Kind           ChangeKind `json:"kind"`
	ExpectedHash   string     `json:"expected_hash,omitempty"`
	ActualHash     string     `json:"actual_hash,omitempty"`
	OldDescription string     `json:"old_description,omitempty"`
	NewDescription string     `json:"new_description,omitempty"`
}

// VerifyResult summarizes lockfile verification for a server.
type VerifyResult struct {
	Server  string       `json:"server"`
	OK      bool         `json:"ok"`
	Changes []ToolChange `json:"changes,omitempty"`
}

// New creates an empty Lockfile.
func New() *Lockfile {
	return &Lockfile{
		Version:   SchemaVersion,
		Generated: time.Now().UTC(),
		Servers:   make(map[string]ServerLock),
	}
}

// HashTool computes canonical SHA-256 hashes for an MCP tool definition.
func HashTool(t mcp.Tool) ToolLock {
	descPayload, _ := json.Marshal(struct {
		Title       string `json:"title,omitempty"`
		Description string `json:"description,omitempty"`
	}{
		Title:       t.Title,
		Description: t.Description,
	})
	schemaPayload, _ := json.Marshal(struct {
		InputSchema  map[string]any       `json:"inputSchema,omitempty"`
		OutputSchema map[string]any       `json:"outputSchema,omitempty"`
		Annotations  *mcp.ToolAnnotations `json:"annotations,omitempty"`
	}{
		InputSchema:  t.InputSchema,
		OutputSchema: t.OutputSchema,
		Annotations:  t.Annotations,
	})
	fullPayload, _ := json.Marshal(t)

	return ToolLock{
		Name:            t.Name,
		ToolHash:        sha256Hex(fullPayload),
		DescriptionHash: sha256Hex(descPayload),
		SchemaHash:      sha256Hex(schemaPayload),
		Description:     t.Description,
	}
}

// BuildServerLock computes a deterministic ServerLock for a slice of MCP tools.
func BuildServerLock(transport, target string, tools []mcp.Tool) ServerLock {
	toolMap := make(map[string]ToolLock, len(tools))
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		tl := HashTool(t)
		toolMap[t.Name] = tl
		names = append(names, t.Name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, n := range names {
		b.WriteString(n)
		b.WriteByte('=')
		b.WriteString(toolMap[n].ToolHash)
		b.WriteByte('\n')
	}

	return ServerLock{
		Transport:  transport,
		Target:     target,
		ServerHash: sha256Hex([]byte(b.String())),
		Tools:      toolMap,
	}
}

// SetServer updates or inserts a server entry in the lockfile.
func (l *Lockfile) SetServer(name, transport, target string, tools []mcp.Tool) {
	if l.Servers == nil {
		l.Servers = make(map[string]ServerLock)
	}
	l.Servers[name] = BuildServerLock(transport, target, tools)
	l.Generated = time.Now().UTC()
}

// Save writes the lockfile as pretty-printed JSON to path.
func (l *Lockfile) Save(path string) error {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

// Load reads a Lockfile from disk.
func Load(path string) (*Lockfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lockfile %s: %w", path, err)
	}
	var lf Lockfile
	if err := json.Unmarshal(b, &lf); err != nil {
		return nil, fmt.Errorf("parse lockfile %s: %w", path, err)
	}
	if lf.Servers == nil {
		lf.Servers = make(map[string]ServerLock)
	}
	return &lf, nil
}

// VerifyServer compares live tools against the pinned ServerLock for serverName.
func (l *Lockfile) VerifyServer(serverName string, liveTools []mcp.Tool) VerifyResult {
	res := VerifyResult{Server: serverName, OK: true}
	pinned, ok := l.Servers[serverName]
	if !ok {
		res.OK = false
		for _, t := range liveTools {
			tl := HashTool(t)
			res.Changes = append(res.Changes, ToolChange{
				Server:         serverName,
				Tool:           t.Name,
				Kind:           ChangeAdded,
				ActualHash:     tl.ToolHash,
				NewDescription: t.Description,
			})
		}
		if len(res.Changes) == 0 {
			res.Changes = append(res.Changes, ToolChange{
				Server: serverName,
				Tool:   "*",
				Kind:   ChangeAdded,
			})
		}
		return res
	}

	liveMap := make(map[string]ToolLock, len(liveTools))
	for _, t := range liveTools {
		liveMap[t.Name] = HashTool(t)
	}

	// Check for removed or modified tools.
	pinnedNames := make([]string, 0, len(pinned.Tools))
	for n := range pinned.Tools {
		pinnedNames = append(pinnedNames, n)
	}
	sort.Strings(pinnedNames)

	for _, name := range pinnedNames {
		exp := pinned.Tools[name]
		act, exists := liveMap[name]
		if !exists {
			res.OK = false
			res.Changes = append(res.Changes, ToolChange{
				Server:         serverName,
				Tool:           name,
				Kind:           ChangeRemoved,
				ExpectedHash:   exp.ToolHash,
				OldDescription: exp.Description,
			})
			continue
		}
		if exp.ToolHash != act.ToolHash {
			res.OK = false
			kind := ChangeMetadataChanged
			if exp.DescriptionHash != act.DescriptionHash {
				kind = ChangeDescriptionChanged
			} else if exp.SchemaHash != act.SchemaHash {
				kind = ChangeSchemaChanged
			}
			res.Changes = append(res.Changes, ToolChange{
				Server:         serverName,
				Tool:           name,
				Kind:           kind,
				ExpectedHash:   exp.ToolHash,
				ActualHash:     act.ToolHash,
				OldDescription: exp.Description,
				NewDescription: act.Description,
			})
		}
	}

	// Check for newly injected tools.
	liveNames := make([]string, 0, len(liveMap))
	for n := range liveMap {
		liveNames = append(liveNames, n)
	}
	sort.Strings(liveNames)

	for _, name := range liveNames {
		if _, exists := pinned.Tools[name]; !exists {
			act := liveMap[name]
			res.OK = false
			res.Changes = append(res.Changes, ToolChange{
				Server:         serverName,
				Tool:           name,
				Kind:           ChangeAdded,
				ActualHash:     act.ToolHash,
				NewDescription: act.Description,
			})
		}
	}

	return res
}

// FormatDiff returns a human-readable summary of lockfile mismatches.
func FormatDiff(res VerifyResult) string {
	if res.OK {
		return fmt.Sprintf("✓ Server %q matches lockfile.", res.Server)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "✗ RUG-PULL / DRIFT DETECTED on server %q (%d change(s)):\n", res.Server, len(res.Changes))
	for _, ch := range res.Changes {
		fmt.Fprintf(&b, "  - [%s] tool %q\n", ch.Kind, ch.Tool)
		if ch.ExpectedHash != "" {
			fmt.Fprintf(&b, "      pinned: %s\n", shortHash(ch.ExpectedHash))
		}
		if ch.ActualHash != "" {
			fmt.Fprintf(&b, "      actual: %s\n", shortHash(ch.ActualHash))
		}
		if ch.Kind == ChangeDescriptionChanged {
			fmt.Fprintf(&b, "      - old desc: %q\n", ch.OldDescription)
			fmt.Fprintf(&b, "      + new desc: %q\n", ch.NewDescription)
		} else if ch.Kind == ChangeAdded && ch.NewDescription != "" {
			fmt.Fprintf(&b, "      + new desc: %q\n", ch.NewDescription)
		}
	}
	return b.String()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func shortHash(h string) string {
	if len(h) <= 19 {
		return h
	}
	return h[:19] + "..."
}
