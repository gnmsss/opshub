//go:build !unix

package app

import "context"

func acquireSetupFileLock(_ context.Context, _ string) (func(), error) {
	return func() {}, nil
}
