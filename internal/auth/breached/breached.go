// Package breached tells whether a password appears in public lists of
// compromised passwords.
package breached

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strings"
	"sync"
)

//go:embed passwords.txt.gz
var compressed []byte

var (
	once sync.Once
	set  map[string]struct{}
)

func load() {
	set = map[string]struct{}{}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		panic("breached: the embedded list is unreadable: " + err.Error())
	}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		set[scanner.Text()] = struct{}{}
	}
	if err := scanner.Err(); err != nil {
		panic("breached: the embedded list is unreadable: " + err.Error())
	}
}

// Contains reports whether password, case aside, is a known compromised one.
func Contains(password string) bool {
	once.Do(load)
	_, found := set[strings.ToLower(password)]
	return found
}

// Size is the number of passwords in the list.
func Size() int {
	once.Do(load)
	return len(set)
}
