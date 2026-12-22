package nuclei

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

const schemaFile = "nuclei-jsonschema.json"

// node is the part of the engine's template schema that names the fields.
type node struct {
	Ref        string          `json:"$ref"`
	Defs       map[string]node `json:"$defs"`
	Properties map[string]node `json:"properties"`
	Items      *node           `json:"items"`
	Additional json.RawMessage `json:"additionalProperties"`
}

func readSchema(path string) (*node, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	var root node
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: %w", schemaFile, err)
	}
	top := root.resolve(&root)
	if len(top.Properties) == 0 || string(top.Additional) != "false" {
		return nil, fmt.Errorf("%s: unexpected shape", schemaFile)
	}
	return &root, nil
}

func (root *node) resolve(n *node) *node {
	if name, ok := strings.CutPrefix(n.Ref, "#/$defs/"); ok {
		if d, ok := root.Defs[name]; ok {
			return &d
		}
	}
	return n
}

// unknownField returns a field that the engine has no place for, or "". The
// engine decodes strictly and refuses a template with such a field.
func (root *node) unknownField(doc *yaml.Node) string {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return root.unknown(doc.Content[0], root)
	}
	return ""
}

func (root *node) unknown(y *yaml.Node, n *node) string {
	n = root.resolve(n)
	switch y.Kind {
	case yaml.AliasNode:
		return root.unknown(y.Alias, n)
	case yaml.SequenceNode:
		if n.Items != nil {
			for _, item := range y.Content {
				if f := root.unknown(item, n.Items); f != "" {
					return f
				}
			}
		}
	case yaml.MappingNode:
		if len(n.Properties) == 0 {
			return "" // free-form
		}
		for i := 0; i+1 < len(y.Content); i += 2 {
			key := y.Content[i].Value
			next, ok := n.Properties[key]
			if !ok {
				if string(n.Additional) == "false" {
					return key
				}
				continue
			}
			if f := root.unknown(y.Content[i+1], &next); f != "" {
				return f
			}
		}
	}
	return ""
}
