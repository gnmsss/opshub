// Package deploy embeds deployment assets served by opshub-server.
package deploy

import _ "embed"

//go:embed install.sh
var InstallScript []byte
