package nginx

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/norcms/agh-relay-agent/proto"
)

const fileMode = 0o640

// Runner executes nginx control commands and checks the master process.
type Runner interface {
	Run(ctx context.Context, command []string) (stderr string, err error)
	MasterAlive() bool
}

// ExecRunner is the production Runner.
type ExecRunner struct{}

// Run executes command and returns combined output because nginx writes both
// successful diagnostics and failures to stderr.
func (ExecRunner) Run(ctx context.Context, command []string) (output string, err error) {
	if len(command) == 0 {
		return "", errors.New("empty command")
	}
	b, err := exec.CommandContext(ctx, command[0], command[1:]...).CombinedOutput()

	return string(b), err
}

// MasterAlive checks Linux procfs without introducing a pgrep dependency.
func (ExecRunner) MasterAlive() bool {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, entry := range entries {
		if _, err = strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		cmdline, readErr := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if readErr == nil && strings.Contains(strings.ReplaceAll(string(cmdline), "\x00", " "), "nginx: master process") {
			return true
		}
	}

	return false
}

// Manager owns the serialized nginx apply transaction.
type Manager struct {
	includeDir string
	testCmd    []string
	reloadCmd  []string
	runner     Runner
	postDelay  time.Duration

	mu         sync.Mutex
	generation uint64
	reloadOK   bool
}

// NewManager returns an nginx apply manager.
func NewManager(includeDir string, testCmd, reloadCmd []string, runner Runner) (*Manager, error) {
	if includeDir == "" {
		return nil, errors.New("nginx include directory is required")
	} else if !filepath.IsAbs(includeDir) || strings.ContainsAny(includeDir, "\x00\r\n\t ;{}") {
		return nil, errors.New("nginx include directory must be a safe absolute path")
	} else if len(testCmd) == 0 || len(reloadCmd) == 0 {
		return nil, errors.New("nginx test and reload commands are required")
	} else if runner == nil {
		return nil, errors.New("nginx command runner is required")
	}

	return &Manager{
		includeDir: includeDir,
		testCmd:    append([]string(nil), testCmd...),
		reloadCmd:  append([]string(nil), reloadCmd...),
		runner:     runner,
		postDelay:  2 * time.Second,
	}, nil
}

// Apply renders, validates, reloads and post-validates a generation.  Any
// failure restores both previous include files before returning.
func (m *Manager) Apply(ctx context.Context, c proto.ConfigApply, learnedSource netip.Addr) (ack proto.ConfigAck) {
	m.mu.Lock()
	defer m.mu.Unlock()

	ack.Generation = c.Generation
	if c.Generation < m.generation {
		ack.Stderr = fmt.Sprintf("stale generation %d; current generation is %d", c.Generation, m.generation)

		return ack
	} else if c.Generation == m.generation && m.generation != 0 {
		ack.OK = true

		return ack
	}

	rendered, err := Render(c, learnedSource, m.includeDir)
	if err != nil {
		ack.Stderr = err.Error()

		return ack
	}
	if err = os.MkdirAll(m.includeDir, 0o750); err != nil {
		ack.Stderr = fmt.Sprintf("create include directory: %v", err)

		return ack
	}

	streamPath := filepath.Join(m.includeDir, "stream.conf")
	httpPath := filepath.Join(m.includeDir, "http.conf")
	streamOld, err := snapshot(streamPath)
	if err != nil {
		ack.Stderr = fmt.Sprintf("snapshot stream config: %v", err)
		return ack
	}
	httpOld, err := snapshot(httpPath)
	if err != nil {
		ack.Stderr = fmt.Sprintf("snapshot http config: %v", err)
		return ack
	}

	if err = writeCandidate(streamPath, rendered.Stream); err == nil {
		err = writeCandidate(httpPath, rendered.HTTP)
	}
	if err == nil {
		err = installCandidate(streamPath)
	}
	if err == nil {
		err = installCandidate(httpPath)
	}
	if err != nil {
		_ = restore(streamPath, streamOld)
		_ = restore(httpPath, httpOld)
		ack.Stderr = fmt.Sprintf("stage nginx configuration: %v", err)

		return ack
	}

	output, testErr := m.runner.Run(ctx, m.testCmd)
	if testErr != nil {
		rollbackErr := restorePair(streamPath, streamOld, httpPath, httpOld)
		ack.Stderr = combineFailure("nginx -t failed", output, testErr, rollbackErr)

		return ack
	}

	output, err = m.runner.Run(ctx, m.reloadCmd)
	if err != nil {
		rollbackErr := restorePair(streamPath, streamOld, httpPath, httpOld)
		_, reloadErr := m.runner.Run(ctx, m.reloadCmd)
		ack.Stderr = combineFailure("nginx reload failed", output, err, errors.Join(rollbackErr, reloadErr))
		m.reloadOK = false

		return ack
	}

	timer := time.NewTimer(m.postDelay)
	select {
	case <-ctx.Done():
		timer.Stop()
		err = ctx.Err()
	case <-timer.C:
	}
	if err == nil {
		output, err = m.runner.Run(ctx, m.testCmd)
	}
	if err == nil && !m.runner.MasterAlive() {
		err = errors.New("nginx master process is not alive")
	}
	if err != nil {
		rollbackErr := restorePair(streamPath, streamOld, httpPath, httpOld)
		_, reloadErr := m.runner.Run(context.WithoutCancel(ctx), m.reloadCmd)
		ack.Stderr = combineFailure("nginx post-reload validation failed", output, err, errors.Join(rollbackErr, reloadErr))
		m.reloadOK = false

		return ack
	}

	m.generation = c.Generation
	m.reloadOK = true
	ack.OK = true

	return ack
}

// Status reports the last accepted generation and reload state.
func (m *Manager) Status() (generation uint64, reloadOK bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.generation, m.reloadOK
}

// Disable installs empty includes and reloads nginx.  Critical self-checks use
// it to stop relay traffic immediately.
func (m *Manager) Disable(ctx context.Context, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := os.MkdirAll(m.includeDir, 0o750); err != nil {
		return err
	}
	streamPath := filepath.Join(m.includeDir, "stream.conf")
	httpPath := filepath.Join(m.includeDir, "http.conf")
	streamOld, err := snapshot(streamPath)
	if err != nil {
		return err
	}
	httpOld, err := snapshot(httpPath)
	if err != nil {
		return err
	}
	disabled := []byte(fmt.Sprintf("# Relay disabled by agh-relay-agent: %s\n", sanitizeComment(reason)))
	if err := writeCandidate(streamPath, disabled); err != nil {
		return err
	}
	if err := writeCandidate(httpPath, disabled); err != nil {
		return err
	}
	if err := installCandidate(streamPath); err != nil {
		return err
	}
	if err := installCandidate(httpPath); err != nil {
		_ = restore(streamPath, streamOld)
		return err
	}
	output, err := m.runner.Run(ctx, m.testCmd)
	if err != nil {
		_ = restorePair(streamPath, streamOld, httpPath, httpOld)
		return fmt.Errorf("validate disabled config: %w: %s", err, strings.TrimSpace(output))
	}
	output, err = m.runner.Run(ctx, m.reloadCmd)
	if err != nil {
		_ = restorePair(streamPath, streamOld, httpPath, httpOld)
		_, _ = m.runner.Run(context.WithoutCancel(ctx), m.reloadCmd)
		return fmt.Errorf("reload disabled config: %w: %s", err, strings.TrimSpace(output))
	}
	m.reloadOK = false
	m.generation = 0

	return nil
}

func sanitizeComment(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "\n", " "), "\r", " ")
}

type fileSnapshot struct {
	data   []byte
	mode   fs.FileMode
	exists bool
}

func snapshot(path string) (fileSnapshot, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return fileSnapshot{}, nil
	} else if err != nil {
		return fileSnapshot{}, err
	}
	info, statErr := os.Stat(path)
	if statErr != nil {
		return fileSnapshot{}, statErr
	}

	return fileSnapshot{data: data, mode: info.Mode().Perm(), exists: true}, nil
}

func writeCandidate(path string, data []byte) error {
	newPath := path + ".new"
	if err := os.WriteFile(newPath, data, fileMode); err != nil {
		return err
	}
	file, err := os.OpenFile(newPath, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	err = file.Sync()
	closeErr := file.Close()

	return errors.Join(err, closeErr)
}

func installCandidate(path string) error {
	return os.Rename(path+".new", path)
}

func restore(path string, old fileSnapshot) error {
	if !old.exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}

		return nil
	}
	tmp := path + ".rollback"
	if err := os.WriteFile(tmp, old.data, old.mode); err != nil {
		return err
	}

	return os.Rename(tmp, path)
}

func restorePair(streamPath string, stream fileSnapshot, httpPath string, http fileSnapshot) error {
	return errors.Join(restore(streamPath, stream), restore(httpPath, http))
}

func combineFailure(prefix, output string, primary, rollback error) string {
	parts := []string{fmt.Sprintf("%s: %v", prefix, primary)}
	if output = strings.TrimSpace(output); output != "" {
		parts = append(parts, output)
	}
	if rollback != nil {
		parts = append(parts, fmt.Sprintf("rollback: %v", rollback))
	}

	return strings.Join(parts, "\n")
}
