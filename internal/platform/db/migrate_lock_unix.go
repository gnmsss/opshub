//go:build unix

package db

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// acquireFileLock acquires an exclusive OS-level flock on lockFile.
// The lock file itself is intentionally retained on unlock to avoid the classic
// Unix unlink-vs-flock inode race between concurrent processes.
func acquireFileLock(ctx context.Context, lockFile string) (func(), error) {
	f, err := os.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	fd := int(f.Fd())

	// Fast path: try non-blocking acquisition first.
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return makeFileUnlock(f), nil
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			_ = f.Close()
			return nil, err
		}
		break
	}

	// Slow path without cancellation: block directly in the kernel (retrying EINTR).
	if ctx.Done() == nil {
		for {
			err = unix.Flock(fd, unix.LOCK_EX)
			if err == nil {
				return makeFileUnlock(f), nil
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			_ = f.Close()
			return nil, err
		}
	}

	// Slow path with context cancellation: poll LOCK_NB so cancellation never
	// leaks a blocked goroutine or file descriptor.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-ticker.C:
			err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				return makeFileUnlock(f), nil
			}
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			_ = f.Close()
			return nil, err
		}
	}
}

func makeFileUnlock(f *os.File) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
		})
	}
}
