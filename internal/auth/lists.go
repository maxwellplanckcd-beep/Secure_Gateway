package auth

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// readList reads one identity per line. Empty lines and lines starting with # are skipped.
// A file that doesn't exist is an empty list.
func readList(file string) (map[string]bool, error) {
	out := map[string]bool{}
	f, err := os.Open(file)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && line[0] != '#' {
			out[strings.ToLower(line)] = true
		}
	}
	return out, sc.Err()
}

// DenyList is a set of identities that may not connect, kept in a file.
type DenyList struct {
	file string // "" keeps the list in memory only
	mu   sync.RWMutex
	ids  map[string]bool
}

// LoadDenyList reads file.
func LoadDenyList(file string) (*DenyList, error) {
	d := &DenyList{file: file, ids: map[string]bool{}}
	return d, d.Reload()
}

// Reload reads the file again. On an error the old list stays in force.
func (d *DenyList) Reload() error {
	if d.file == "" {
		return nil
	}
	ids, err := readList(d.file)
	if err != nil {
		return fmt.Errorf("deny list: %w", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ids = ids
	return nil
}

func (d *DenyList) Has(id string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.ids[strings.ToLower(id)]
}

func (d *DenyList) List() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return slices.Sorted(maps.Keys(d.ids))
}

// Set adds or removes id and saves the file.
func (d *DenyList) Set(id string, denied bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ids := maps.Clone(d.ids)
	if denied {
		ids[strings.ToLower(id)] = true
	} else {
		delete(ids, strings.ToLower(id))
	}
	if d.file != "" {
		// Write a new file and rename it, so a crash never leaves half a list.
		tmp, err := os.CreateTemp(filepath.Dir(d.file), ".deny-*")
		if err != nil {
			return fmt.Errorf("deny list: %w", err)
		}
		defer os.Remove(tmp.Name())
		for _, i := range slices.Sorted(maps.Keys(ids)) {
			fmt.Fprintln(tmp, i)
		}
		if err := errors.Join(tmp.Sync(), tmp.Close(), os.Rename(tmp.Name(), d.file)); err != nil {
			return fmt.Errorf("deny list: %w", err)
		}
	}
	d.ids = ids
	return nil
}

// AllowlistFile is an Authorizer that accepts the identities in a file. The file is read on
// every call: attaches are rare, and an edit takes effect at once.
type AllowlistFile string

func (f AllowlistFile) Authorize(_ context.Context, identity string, _ *x509.Certificate) error {
	ids, err := readList(string(f))
	if err != nil {
		return err
	}
	if !ids[identity] {
		return fmt.Errorf("%s is not in %s", identity, string(f))
	}
	return nil
}
