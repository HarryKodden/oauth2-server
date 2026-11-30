package config

import (
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// WriteYAML encodes the effective configuration as YAML to w.
// The output includes secrets (JWT keys, client secrets, upstream credentials, etc.).
func (c *Config) WriteYAML(w io.Writer) error {
	enc := yaml.NewEncoder(w)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return fmt.Errorf("encode config yaml: %w", err)
	}
	return enc.Close()
}

// DumpYAMLToFile writes the effective configuration to path ("-" or empty = stdout).
func (c *Config) DumpYAMLToFile(path string) error {
	var (
		w   io.Writer = os.Stdout
		out *os.File
		err error
	)
	if path != "" && path != "-" {
		out, err = os.Create(path)
		if err != nil {
			return fmt.Errorf("create dump file: %w", err)
		}
		defer out.Close()
		w = out
	}
	return c.WriteYAML(w)
}
