package utils

import (
	"embed"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseDictionary_Deduplicate(t *testing.T) {
	raw := "root\nadmin\nroot\n\ntest\nadmin\n"
	result := ParseDictionary(raw)
	assert.Equal(t, []string{"root", "admin", "test"}, result)
}

func TestParseDictionary_Empty(t *testing.T) {
	assert.Empty(t, ParseDictionary(""))
	assert.Empty(t, ParseDictionary("\n\n\n"))
}

func TestLoadDictionary_MissingFile(t *testing.T) {
	var fs embed.FS
	_, err := LoadDictionary(fs, "nonexistent.txt")
	assert.Error(t, err)
}

func TestNewIterator(t *testing.T) {
	dict := []string{"root", "admin", "test"}
	iter := NewIterator(dict)

	var collected []string
	for iter.HasNext() {
		collected = append(collected, iter.Next())
	}
	assert.Equal(t, dict, collected)
	assert.False(t, iter.HasNext())
}

func TestNewIterator_Empty(t *testing.T) {
	iter := NewIterator(nil)
	assert.False(t, iter.HasNext())
}

func TestNewIterator_Reset(t *testing.T) {
	dict := []string{"a", "b"}
	iter := NewIterator(dict)
	iter.Next()
	iter.Next()
	assert.False(t, iter.HasNext())

	iter.Reset()
	assert.True(t, iter.HasNext())
	assert.Equal(t, "a", iter.Next())
}
