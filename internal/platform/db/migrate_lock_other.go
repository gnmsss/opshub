//go:build !unix

package db

import "context"

func acquireFileLock(_ context.Context, _ string) (func(), error) {
	return func() {}, nil
}
