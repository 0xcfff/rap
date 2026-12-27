package document

import (
	"bytes"
	"errors"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/0xcfff/rap/internal/diag"
)

// All functions return *diag.Error values, several of them joined with
// errors.Join when a file has several problems. name is what errors call the
// file.

// ReadPolicy reads a file that holds exactly one ResourceAccessPolicy.
func ReadPolicy(name string, data []byte) (*Policy, error) {
	if _, err := parse(name, data); err != nil {
		return nil, err
	}
	return nil, diag.NotImplemented("reading policies")
}

// ReadConfig reads rap.yaml.
func ReadConfig(name string, data []byte) (*Config, error) {
	if _, err := parse(name, data); err != nil {
		return nil, err
	}
	return nil, diag.NotImplemented("reading rap.yaml")
}

// ReadValues reads a values file: one plain YAML map without apiVersion.
func ReadValues(name string, data []byte) (*Values, error) {
	if _, err := parse(name, data); err != nil {
		return nil, err
	}
	return nil, diag.NotImplemented("reading values files")
}

// LoadBindings reads the bindings in the given files and folders, in order.
// Folders are not searched recursively; their *.yaml and *.yml files are read
// by name. IDs are unique over all paths. Other rap documents in a folder are
// checked and left out.
func LoadBindings(paths []string) ([]Binding, error) {
	return nil, diag.NotImplemented("reading bindings")
}

// parse splits a file into its YAML documents, with positions.
func parse(name string, data []byte) ([]*yaml.Node, error) {
	var docs []*yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			// The parser's message can quote the file, and so a secret.
			return nil, &diag.Error{File: name, Reason: "not valid YAML"}
		}
		docs = append(docs, &n)
	}
}
