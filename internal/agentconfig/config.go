// Package agentconfig loads the deliberately small node-local configuration.
package agentconfig

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the complete agent.yaml schema.  Relay policy is never stored
// here; the platform sends it over the authenticated control channel.
type Config struct {
	// Token is accepted only when loading the pre-M9 schema.  New writes use
	// CurrentToken so interrupted rotations can be recovered unambiguously.
	Token             string      `yaml:"token,omitempty"`
	CurrentToken      string      `yaml:"current_token,omitempty"`
	PendingToken      string      `yaml:"pending_token,omitempty"`
	PendingSince      *time.Time  `yaml:"pending_since,omitempty"`
	PendingGraceHours uint32      `yaml:"pending_grace_hours,omitempty"`
	EnrollmentToken   string      `yaml:"enrollment_token,omitempty"`
	EnrollmentExpires *time.Time  `yaml:"enrollment_expires,omitempty"`
	Listen            string      `yaml:"listen"`
	Nginx             NginxConfig `yaml:"nginx"`
}

// NginxConfig defines only the local integration points.
type NginxConfig struct {
	IncludeDir string   `yaml:"include_dir"`
	ReloadCmd  []string `yaml:"reload_cmd"`
	TestCmd    []string `yaml:"test_cmd"`
}

// Load reads and strictly validates agent.yaml.
func Load(path string) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open agent config: %w", err)
	}
	defer f.Close()

	return Decode(f)
}

// Decode strictly decodes one YAML document.
func Decode(r io.Reader) (c Config, err error) {
	decoder := yaml.NewDecoder(r)
	decoder.KnownFields(true)
	if err = decoder.Decode(&c); err != nil {
		return c, fmt.Errorf("decode agent config: %w", err)
	}
	var extra any
	if err = decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return c, errors.New("agent config must contain exactly one YAML document")
	}
	if c.CurrentToken == "" && c.Token != "" {
		c.CurrentToken = c.Token
		c.Token = ""
	}
	if strings.TrimSpace(c.CurrentToken) == "" && strings.TrimSpace(c.EnrollmentToken) == "" {
		return c, errors.New("agent config current_token or enrollment_token is required")
	} else if c.PendingToken != "" && c.PendingSince == nil {
		return c, errors.New("agent config pending_since is required with pending_token")
	} else if c.EnrollmentToken != "" && c.EnrollmentExpires == nil {
		return c, errors.New("agent config enrollment_expires is required with enrollment_token")
	} else if strings.TrimSpace(c.Listen) == "" {
		return c, errors.New("agent config listen is required")
	} else if strings.TrimSpace(c.Nginx.IncludeDir) == "" {
		return c, errors.New("agent config nginx.include_dir is required")
	} else if len(c.Nginx.ReloadCmd) == 0 || len(c.Nginx.TestCmd) == 0 {
		return c, errors.New("agent config nginx reload_cmd and test_cmd are required")
	}

	return c, nil
}

// RedactedYAML returns the printable configuration without the bearer token.
func RedactedYAML(c Config) ([]byte, error) {
	redact(&c)

	return yaml.Marshal(c)
}

// Store owns the mutable credential portion of agent.yaml.  Every mutation is
// an atomic 0600 rewrite of the complete file.
type Store struct {
	mu   sync.RWMutex
	path string
	conf Config
}

// OpenStore loads path and returns a credential store backed by it.
func OpenStore(path string) (s *Store, err error) {
	c, err := Load(path)
	if err != nil {
		return nil, err
	}

	return &Store{path: path, conf: c}, nil
}

// Config returns a copy of the current complete configuration.
func (s *Store) Config() (c Config) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.conf
}

// Authenticate reports whether token is a currently accepted credential and
// whether it was the one-time enrollment credential.
func (s *Store) Authenticate(token string, now time.Time) (ok, enrollment bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	_ = s.expireLocked(now)
	if constantEqual(token, s.conf.CurrentToken) {
		return true, false
	}
	if s.pendingValidLocked(now) && constantEqual(token, s.conf.PendingToken) {
		return true, false
	}
	if s.conf.EnrollmentExpires != nil && now.Before(*s.conf.EnrollmentExpires) &&
		constantEqual(token, s.conf.EnrollmentToken) {
		return true, true
	}

	return false, false
}

func (s *Store) pendingValidLocked(now time.Time) (ok bool) {
	if s.conf.PendingToken == "" || s.conf.PendingSince == nil {
		return false
	}

	grace := time.Duration(max(1, int(s.conf.PendingGraceHours))) * time.Hour

	return now.Before(s.conf.PendingSince.Add(grace))
}

// Rotate persists token as pending while retaining every previously accepted
// credential.  The old credential is never removed by this operation.
func (s *Store) Rotate(token string, since time.Time, grace time.Duration) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(token) == "" {
		return errors.New("pending token is empty")
	}
	next := s.conf
	next.PendingToken = token
	next.PendingSince = timePointer(since.UTC())
	next.PendingGraceHours = uint32(max(1, int(grace.Hours())))

	return s.saveLocked(next)
}

// Commit promotes a pending token and removes the enrollment and old tokens.
// It is idempotent so a platform recovering after a crash may safely retry it.
func (s *Store) Commit() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conf.PendingToken == "" {
		return nil
	}
	next := s.conf
	next.CurrentToken = next.PendingToken
	next.PendingToken = ""
	next.PendingSince = nil
	next.PendingGraceHours = 0
	next.EnrollmentToken = ""
	next.EnrollmentExpires = nil

	return s.saveLocked(next)
}

// Rollback discards only the pending token and keeps the current or enrollment
// credential usable.
func (s *Store) Rollback() (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conf.PendingToken == "" {
		return nil
	}
	next := s.conf
	next.PendingToken = ""
	next.PendingSince = nil
	next.PendingGraceHours = 0

	return s.saveLocked(next)
}

// Expire independently removes stale pending and enrollment credentials.
func (s *Store) Expire(now time.Time) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.expireLocked(now)
}

func (s *Store) expireLocked(now time.Time) (err error) {
	next := s.conf
	changed := false
	if next.PendingSince != nil {
		grace := time.Duration(max(1, int(next.PendingGraceHours))) * time.Hour
		if !now.Before(next.PendingSince.Add(grace)) {
			next.PendingToken = ""
			next.PendingSince = nil
			next.PendingGraceHours = 0
			changed = true
		}
	}
	if next.EnrollmentExpires != nil && !now.Before(*next.EnrollmentExpires) {
		next.EnrollmentToken = ""
		next.EnrollmentExpires = nil
		changed = true
	}
	if !changed {
		return nil
	}

	return s.saveLocked(next)
}

func (s *Store) saveLocked(next Config) (err error) {
	info, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("stat agent config: %w", err)
	} else if info.Mode().Perm()&0o222 == 0 {
		return errors.New("agent config is read-only")
	}

	b, err := yaml.Marshal(next)
	if err != nil {
		return fmt.Errorf("encode agent config: %w", err)
	}
	dir := filepath.Dir(s.path)
	f, err := os.CreateTemp(dir, ".agent.yaml.*")
	if err != nil {
		return fmt.Errorf("create pending agent config: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(tmp, int(stat.Uid), int(stat.Gid))
	}
	if err = f.Chmod(0o600); err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return fmt.Errorf("write pending agent config: %w", err)
	} else if closeErr != nil {
		return fmt.Errorf("close pending agent config: %w", closeErr)
	} else if err = os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("replace agent config: %w", err)
	}

	s.conf = next

	return nil
}

func constantEqual(got, want string) (ok bool) {
	if want == "" || len(got) != len(want) {
		return false
	}

	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func redact(c *Config) {
	for _, token := range []*string{
		&c.Token,
		&c.CurrentToken,
		&c.PendingToken,
		&c.EnrollmentToken,
	} {
		if *token != "" {
			*token = "<redacted>"
		}
	}
}

func timePointer(t time.Time) *time.Time { return &t }
