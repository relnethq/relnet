// Package api holds the public HTTP contract of the control server.
package api

import _ "embed"

// OpenAPI is api/openapi.yaml, served at GET /v1/openapi.yaml.
//
//go:embed openapi.yaml
var OpenAPI []byte
