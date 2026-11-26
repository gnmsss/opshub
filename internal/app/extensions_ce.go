//go:build !ee

package app

import (
	"context"

	platformdb "opshub/internal/platform/db"
	"opshub/internal/platform/extension"
)

// BuildEdition identifies the compile-time edition ("ce" without -tags ee).
const BuildEdition = "ce"

// ApplyEditionMigrations is a no-op in CE builds (zero EE tables exist in pure CE).
func ApplyEditionMigrations(_ context.Context, _ *platformdb.DB) error {
	return nil
}

func registerEditionExtensions(_ context.Context, _ *extension.Registry, _ ExtensionDeps) error {
	// Pure CE Core: zero EE business code is compiled into this binary.
	return nil
}
