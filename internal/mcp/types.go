package mcp

import (
	"encoding/json"
	"fmt"
)

// ProtocolVersion is the default MCP protocol version advertised during initialization.
const ProtocolVersion = "2026-07-28"

// JSONRPCVersion is the required JSON-RPC version for MCP messages.
const JSONRPCVersion = "2.0"

// Message represents a JSON-RPC 2.0 request, response, or notification.
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// IsRequest returns true if the message is a JSON-RPC request (has method and non-null ID).
func (m *Message) IsRequest() bool {
	return m.Method != "" && len(m.ID) > 0 && string(m.ID) != "null"
}

// IsNotification returns true if the message has a method and no ID.
func (m *Message) IsNotification() bool {
	return m.Method != "" && (len(m.ID) == 0 || string(m.ID) == "null")
}

// IsResponse returns true if the message is a JSON-RPC response (no method, has ID).
func (m *Message) IsResponse() bool {
	return m.Method == "" && len(m.ID) > 0
}

// IDKey returns a canonical string key for correlating request/response IDs.
func (m *Message) IDKey() string {
	return string(m.ID)
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// Standard and mcp-preflight JSON-RPC error codes.
const (
	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternalError  = -32603

	// Custom policy enforcement error codes (JSON-RPC server error range -32000..-32099).
	ErrCodePolicyDenied   = -32010
	ErrCodeRugPullBlocked = -32011
	ErrCodeRateLimited    = -32012
	ErrCodeTaintBlocked   = -32013
	ErrCodeResponseBlock  = -32014
)

// Tool represents an MCP tool definition returned by tools/list.
type Tool struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description,omitempty"`
	InputSchema  map[string]any   `json:"inputSchema,omitempty"`
	OutputSchema map[string]any   `json:"outputSchema,omitempty"`
	Annotations  *ToolAnnotations `json:"annotations,omitempty"`
}

// ToolAnnotations captures MCP behavioral hints (readOnlyHint, destructiveHint, etc.).
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// ToolsListResult is the payload of a tools/list response.
type ToolsListResult struct {
	Tools      []Tool `json:"tools"`
	NextCursor string `json:"nextCursor,omitempty"`
}

// ToolCallParams is the payload of a tools/call request.
type ToolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// ContentItem is a single item inside a tools/call result.
type ContentItem struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	URI      string `json:"uri,omitempty"`
}

// ToolCallResult is the payload of a tools/call response.
type ToolCallResult struct {
	Content           []ContentItem  `json:"content"`
	StructuredContent map[string]any `json:"structuredContent,omitempty"`
	IsError           bool           `json:"isError,omitempty"`
}

// ExtractText concatenates all text content items from a ToolCallResult.
func (r *ToolCallResult) ExtractText() string {
	var out string
	for i, c := range r.Content {
		if c.Text != "" {
			if i > 0 && out != "" {
				out += "\n"
			}
			out += c.Text
		}
	}
	return out
}

// InitializeParams is sent on MCP initialize.
type InitializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ClientInfo      Implementation `json:"clientInfo"`
}

// Implementation describes an MCP client or server.
type Implementation struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InitializeResult is returned by MCP initialize.
type InitializeResult struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    map[string]any `json:"capabilities"`
	ServerInfo      Implementation `json:"serverInfo"`
	Instructions    string         `json:"instructions,omitempty"`
}

// NewErrorResponse constructs a JSON-RPC error response matching reqID.
func NewErrorResponse(reqID json.RawMessage, code int, msg string, data any) (*Message, error) {
	var rawData json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		rawData = b
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      reqID,
		Error: &RPCError{
			Code:    code,
			Message: msg,
			Data:    rawData,
		},
	}, nil
}

// NewResultResponse constructs a JSON-RPC success response matching reqID.
func NewResultResponse(reqID json.RawMessage, result any) (*Message, error) {
	b, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &Message{
		JSONRPC: JSONRPCVersion,
		ID:      reqID,
		Result:  b,
	}, nil
}
