//go:build !linux

package control

import "context"

func checkComposeRuntime(_ context.Context, _ string, _ [32]byte, _ string, _ bool) ComposeRuntimeStatus {
	return composeRuntimeUnsupported
}
