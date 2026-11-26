//go:build !unix

package control

import "os/exec"

func configureProcessGroup(_ *exec.Cmd) {}
