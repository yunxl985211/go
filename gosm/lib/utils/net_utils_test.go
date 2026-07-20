package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseIPRange_SingleIP(t *testing.T) {
	ips, err := ParseIPRange("192.168.1.1")
	assert.NoError(t, err)
	assert.Equal(t, []string{"192.168.1.1"}, ips)
}

func TestParseIPRange_CIDR24(t *testing.T) {
	ips, err := ParseIPRange("192.168.1.0/24")
	assert.NoError(t, err)
	assert.Len(t, ips, 256)
	assert.Equal(t, "192.168.1.0", ips[0])
	assert.Equal(t, "192.168.1.255", ips[255])
}

func TestParseIPRange_CIDR30(t *testing.T) {
	ips, err := ParseIPRange("10.0.0.0/30")
	assert.NoError(t, err)
	assert.Len(t, ips, 4)
}

func TestParseIPRange_HyphenRange(t *testing.T) {
	ips, err := ParseIPRange("192.168.1.1-50")
	assert.NoError(t, err)
	assert.Len(t, ips, 50)
	assert.Equal(t, "192.168.1.1", ips[0])
	assert.Equal(t, "192.168.1.50", ips[49])
}

func TestParseIPRange_FullHyphenRange(t *testing.T) {
	ips, err := ParseIPRange("192.168.1.1-192.168.1.5")
	assert.NoError(t, err)
	assert.Len(t, ips, 5)
	assert.Equal(t, "192.168.1.5", ips[4])
}

func TestParseIPRange_Invalid(t *testing.T) {
	_, err := ParseIPRange("not-an-ip")
	assert.Error(t, err)

	_, err = ParseIPRange("192.168.1.0/33")
	assert.Error(t, err)

	_, err = ParseIPRange("192.168.1.1-300")
	assert.Error(t, err)
}

func TestIsValidIP(t *testing.T) {
	assert.True(t, IsValidIP("192.168.1.1"))
	assert.True(t, IsValidIP("10.0.0.1"))
	assert.True(t, IsValidIP("255.255.255.255"))
	assert.True(t, IsValidIP("0.0.0.0"))
	assert.False(t, IsValidIP("256.1.1.1"))
	assert.False(t, IsValidIP("1.2.3"))
	assert.False(t, IsValidIP("not-an-ip"))
	assert.False(t, IsValidIP(""))
}

func TestIsPrivateIP(t *testing.T) {
	assert.True(t, IsPrivateIP("10.0.0.1"))
	assert.True(t, IsPrivateIP("192.168.1.1"))
	assert.True(t, IsPrivateIP("172.16.0.1"))
	assert.False(t, IsPrivateIP("8.8.8.8"))
	assert.False(t, IsPrivateIP("1.1.1.1"))
}
