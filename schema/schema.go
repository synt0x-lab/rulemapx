// Package schema embeds the published JSON Schema.
package schema

import _ "embed"

// JSON is the schema of rulemapx.json.
//
//go:embed rulemapx.schema.json
var JSON []byte
