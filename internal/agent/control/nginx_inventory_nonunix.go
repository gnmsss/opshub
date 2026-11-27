//go:build !unix

package control

import (
	"io/fs"
	"os"
)

func openNginxInventoryPath(string, bool) (*os.File, error) { return nil, fs.ErrPermission }
func trustedNginxPath(string) bool                          { return false }
