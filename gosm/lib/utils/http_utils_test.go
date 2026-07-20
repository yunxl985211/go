package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBuildRawHTTP_GET(t *testing.T) {
	raw := BuildRawHTTP("GET", "http://example.com/path?foo=bar", map[string]string{"Host": "example.com"}, "")
	assert.Contains(t, raw, "GET /path?foo=bar HTTP/1.1")
	assert.Contains(t, raw, "Host: example.com")
}

func TestBuildRawHTTP_POST(t *testing.T) {
	raw := BuildRawHTTP("POST", "http://example.com/api", map[string]string{"Content-Type": "application/json"}, `{"key":"value"}`)
	assert.Contains(t, raw, "POST /api HTTP/1.1")
	assert.Contains(t, raw, `{"key":"value"}`)
	assert.Contains(t, raw, "Content-Type: application/json")
}

func TestParseRawHTTP(t *testing.T) {
	raw := "GET /hello HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
	method, path, headers, body, err := ParseRawHTTP(raw)
	assert.NoError(t, err)
	assert.Equal(t, "GET", method)
	assert.Equal(t, "/hello", path)
	assert.Equal(t, "example.com", headers["Host"])
	assert.Equal(t, "", body)
}

func TestParseRawHTTP_WithBody(t *testing.T) {
	raw := "POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nhello=world"
	method, path, headers, body, err := ParseRawHTTP(raw)
	assert.NoError(t, err)
	assert.Equal(t, "POST", method)
	assert.Equal(t, "/submit", path)
	assert.Equal(t, "hello=world", body)
	assert.Equal(t, "11", headers["Content-Length"])
}

func TestSplitChunks(t *testing.T) {
	payload := "ABCDEFGH"
	chunks := SplitChunks(payload, 2)
	assert.Equal(t, []string{"AB", "CD", "EF", "GH"}, chunks)

	chunks = SplitChunks("ABCDE", 2)
	assert.Equal(t, []string{"AB", "CD", "E"}, chunks)
}
