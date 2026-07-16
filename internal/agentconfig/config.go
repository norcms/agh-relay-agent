// Package agentconfig loads the deliberately small node-local configuration.
package agentconfig

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the complete agent.yaml schema.  Relay policy is never stored
// here; the platform sends it over the authenticated control channel.
type Config struct {
	Token  string      `yaml:"token"`
	Listen string      `yaml:"listen"`
	Nginx  NginxConfig `yaml:"nginx"`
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
	if strings.TrimSpace(c.Token) == "" {
		return c, errors.New("agent config token is required")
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
	c.Token = "<redacted>"

	return yaml.Marshal(c)
}
