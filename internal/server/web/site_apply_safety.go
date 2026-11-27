package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/modules/site/domain/nginxparser"
	"opshub/internal/server/remote"
	"opshub/internal/server/store"
)

var (
	errSitePair            = errors.New("证书与私钥无法配对，未修改网站配置")
	errSiteGeneration      = errors.New("新证书文件未确认完整，未修改网站配置")
	errSiteConfigRead      = errors.New("无法确认原网站配置，未修改网站配置")
	ErrSiteConfigOwnership = errors.New("配置文件的 OpsHub 托管归属无法核验，未修改。若确认是该站点的历史托管文件，请恢复首行托管标记后重试")
	errSiteConfigWrite     = errors.New("候选网站配置写入未确认；磁盘状态需要核对，未提交重载")
	errSiteConfigTest      = errors.New("Nginx 配置检查结果未确认；候选磁盘状态需核对，未提交重载")
	errSiteReloadUncertain = errors.New("Nginx 重载结果未确认；候选磁盘配置和证书仍保留，实际服务证书未核验")
)

// Unlike the shared command wrapper, require exactly one terminal frame and
// clean EOF before an exit can justify restoring files. Diagnostic streams
// are not persisted or returned: an arbitrary conf can contain secrets.
func siteExit(ctx context.Context, c agentv1.AgentControlServiceClient, argv []string) (int32, bool) {
	exit, _, ok := siteExitWithStderr(ctx, c, argv)
	return exit, ok
}

// siteExitWithStderr enforces the same strict terminal framing as siteExit and
// returns bounded stderr for structured nginx -t diagnostic parsing.
func siteExitWithStderr(ctx context.Context, c agentv1.AgentControlServiceClient, argv []string) (int32, string, bool) {
	cmd, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if cmd.Err() != nil {
		return 0, "", false
	}
	stream, err := c.Exec(cmd, &agentv1.ExecRequest{Argv: argv, Dir: "/", TimeoutSeconds: 30})
	if err != nil || stream == nil {
		return 0, "", false
	}
	var terminal bool
	var exit int32
	var bytesRead int
	var stderrBuf bytes.Buffer
	for {
		frame, err := stream.Recv()
		if err == io.EOF && terminal && frame == nil {
			return exit, stderrBuf.String(), true
		}
		if err != nil || frame == nil || terminal {
			return 0, "", false
		}
		switch p := frame.GetPayload().(type) {
		case *agentv1.ExecResponse_Stdout:
			bytesRead += len(p.Stdout)
		case *agentv1.ExecResponse_Stderr:
			bytesRead += len(p.Stderr)
			if bytesRead <= 64<<10 {
				stderrBuf.Write(p.Stderr)
			}
		case *agentv1.ExecResponse_ExitCode:
			exit, terminal = p.ExitCode, true
		default:
			return 0, "", false
		}
		if bytesRead > 64<<10 {
			return 0, "", false
		}
	}
}

type diskSiteConfig struct {
	path         string
	bytes        []byte
	exists       bool
	mode         uint32
	owner, group string
}

func requireOwnedConfig(prior diskSiteConfig, header string) error {
	if prior.exists && !nginxparser.HasHeader(string(prior.bytes), header) {
		return ErrSiteConfigOwnership
	}
	return nil
}

func (m *Manager) requireSiteConfigOwnership(ctx context.Context, prior diskSiteConfig, s *store.Site, name string) error {
	if err := requireOwnedConfig(prior, nginxparser.ManagedSiteHeader); err == nil {
		return nil
	}
	// Older raw rollbacks wrote the revision without a header. An exact
	// persisted match is evidence of ownership; the name alone is insufficient.
	if m.store != nil && s.ID > 0 {
		matched, err := m.store.MatchesSiteConfigRevision(ctx, s, name, string(prior.bytes))
		if err != nil {
			return errSiteConfigRead
		}
		if matched {
			return nil
		}
	}
	return ErrSiteConfigOwnership
}

func writeSiteCandidate(ctx context.Context, c agentv1.AgentControlServiceClient, prior, candidate diskSiteConfig) error {
	if !prior.exists {
		return remote.WriteNewFile(ctx, c, candidate.path, candidate.bytes, 0o644)
	}
	return remote.WriteFile(ctx, c, candidate.path, candidate.bytes, 0o644)
}

func managedSiteConfig(raw string) string {
	if nginxparser.HasHeader(raw, nginxparser.ManagedSiteHeader) {
		return raw
	}
	return nginxparser.ManagedSiteHeader + "\n" + raw
}

func readDiskSiteConfig(ctx context.Context, c agentv1.AgentControlServiceClient, p string) (diskSiteConfig, error) {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const maxConfig = 16 << 20
	stream, err := c.ReadFile(rctx, &agentv1.ReadFileRequest{Path: p, MaxSize: maxConfig})
	if status.Code(err) == codes.NotFound && rctx.Err() == nil {
		return confirmSiteConfigAbsent(rctx, c, p)
	}
	if err != nil || stream == nil {
		return diskSiteConfig{}, errSiteConfigRead
	}
	var data []byte
	var sawFrame bool
	var expected int64
	view := diskSiteConfig{path: p, exists: true}
	for {
		reply, err := stream.Recv()
		if err == io.EOF && reply == nil && sawFrame && int64(len(data)) == expected && rctx.Err() == nil {
			view.bytes = data
			return view, nil
		}
		if status.Code(err) == codes.NotFound && reply == nil && !sawFrame && rctx.Err() == nil {
			return confirmSiteConfigAbsent(rctx, c, p)
		}
		if err != nil || reply == nil || len(reply.GetData()) > maxConfig-len(data) {
			return diskSiteConfig{}, errSiteConfigRead
		}
		info := reply.GetInfo()
		if !sawFrame {
			if info == nil || info.GetIsDir() || info.GetIsSymlink() || info.GetSize() < 0 || info.GetSize() > maxConfig {
				return diskSiteConfig{}, errSiteConfigRead
			}
			expected = info.GetSize()
			view.mode, view.owner, view.group = info.GetMode(), info.GetOwner(), info.GetGroup()
		} else if info != nil {
			return diskSiteConfig{}, errSiteConfigRead
		}
		sawFrame = true
		data = append(data, reply.GetData()...)
	}
}

// Agent ReadFile opens before checking Lstat metadata, so a dangling
// link and a nonexistent path both initially return NotFound. Only the
// latter may be treated as no prior config.
func confirmSiteConfigAbsent(ctx context.Context, c agentv1.AgentControlServiceClient, p string) (diskSiteConfig, error) {
	dir := path.Dir(p)
	list, err := c.ListDir(ctx, &agentv1.ListDirRequest{Path: dir})
	if err != nil || list == nil || list.GetPath() != dir || ctx.Err() != nil {
		return diskSiteConfig{}, errSiteConfigRead
	}
	for _, e := range list.GetEntries() {
		if e == nil || e.GetPath() == p || e.GetName() == path.Base(p) {
			return diskSiteConfig{}, errSiteConfigRead
		}
	}
	return diskSiteConfig{path: p}, nil
}

func equalDiskSiteConfig(a, b diskSiteConfig) bool {
	return sameSiteConfigBytes(a, b) && a.mode == b.mode && a.owner == b.owner && a.group == b.group
}

func sameSiteConfigBytes(a, b diskSiteConfig) bool {
	return a.path == b.path && a.exists == b.exists && bytes.Equal(a.bytes, b.bytes)
}

// Restore only the exact candidate observed on disk. This is guarded
// read/write/readback, not an Agent-side compare-and-swap against other
// writers. Controller calls hold the per-server lock.
func restoreDiskSiteConfig(ctx context.Context, c agentv1.AgentControlServiceClient, prior, candidate diskSiteConfig) bool {
	now, err := readDiskSiteConfig(ctx, c, prior.path)
	if err != nil {
		return false
	}
	if equalDiskSiteConfig(now, prior) {
		return true
	}
	if !sameSiteConfigBytes(now, candidate) || (prior.exists &&
		(now.mode != prior.mode || now.owner != prior.owner || now.group != prior.group)) {
		return false
	}
	if prior.exists {
		err = remote.WriteFile(ctx, c, prior.path, prior.bytes, 0o644)
	} else {
		err = remote.Remove(ctx, c, prior.path)
	}
	if err != nil {
		return false
	}
	now, err = readDiskSiteConfig(ctx, c, prior.path)
	return err == nil && equalDiskSiteConfig(now, prior)
}

// A renamed site's previous .conf is parked under a unique sibling
// not selected by *.conf. Renaming the same file retains its metadata; do
// not reconstruct a sensitive deleted config through the write RPC.
func parkedSiteConfig(old diskSiteConfig) (diskSiteConfig, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return diskSiteConfig{}, errSiteConfigWrite
	}
	v := old
	v.path = path.Join(path.Dir(old.path), ".opshub-site-prior-"+hex.EncodeToString(id[:]))
	return v, nil
}

func moveSiteConfig(ctx context.Context, c agentv1.AgentControlServiceClient, from, to diskSiteConfig) bool {
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	src, err := readDiskSiteConfig(rctx, c, from.path)
	if err != nil || !equalDiskSiteConfig(src, from) {
		return false
	}
	dst, err := readDiskSiteConfig(rctx, c, to.path)
	if err != nil || dst.exists {
		return false
	}
	if _, err = c.Rename(rctx, &agentv1.RenameRequest{From: from.path, To: to.path}); err != nil {
		return false
	}
	observed, err := readDiskSiteConfig(rctx, c, to.path)
	if err != nil || !equalDiskSiteConfig(observed, to) {
		return false
	}
	absent, err := readDiskSiteConfig(rctx, c, from.path)
	return err == nil && !absent.exists
}

func restoreSiteConfigs(ctx context.Context, c agentv1.AgentControlServiceClient, prior, candidate, previousName, parked diskSiteConfig) bool {
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	current := restoreDiskSiteConfig(rollback, c, prior, candidate)
	older := true
	if previousName.exists && parked.exists {
		older = moveSiteConfig(rollback, c, parked, previousName)
	}
	return current && older
}

func validateSiteCertPair(s *store.Site) error {
	if s.CertPEM == "" && s.KeyPEM == "" {
		return nil
	}
	// Reapplying a previously saved expired pair should remain possible;
	// upload/issuance still separately make their normal validity checks.
	if _, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM)); err != nil {
		return errSitePair
	}
	return nil
}

// Reserve a fresh directory atomically, never mkdir -p on the generation
// path. Verify the configured parent resolves to that exact canonical path;
// controller assumes the managed filesystem and its privileged owners are
// trusted. Nothing in the legacy per-site directory is written.
func stageSiteCertPair(ctx context.Context, c agentv1.AgentControlServiceClient, env *Env, s *store.Site) (string, error) {
	if !safePathRe.MatchString(env.CertRoot) || env.CertRoot == "/" ||
		path.Clean(env.CertRoot) != env.CertRoot || !strings.HasPrefix(env.CertRoot, "/") {
		return "", errSiteGeneration
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errSiteGeneration
	}
	name := ".opshub-tls-" + hex.EncodeToString(random[:])
	const reserve = `set -eu
PATH=/usr/bin:/bin
export PATH
cd -P "$1"
[ "$(pwd -P)" = "$1" ]
mkdir -m 0700 "$2"
`
	if exit, ok := siteExit(ctx, c, []string{"/bin/sh", "-c", reserve, "opshub-tls-generation", env.CertRoot, name}); !ok || exit != 0 {
		return "", errSiteGeneration
	}
	dir := path.Join(env.CertRoot, name)
	if err := writeNewSitePEM(ctx, c, path.Join(dir, "fullchain.pem"), s.CertPEM, 0o644); err != nil {
		return "", errSiteGeneration
	}
	if err := writeNewSitePEM(ctx, c, path.Join(dir, "privkey.pem"), s.KeyPEM, 0o600); err != nil {
		// If either store loses its acknowledgement, leave only the newly
		// reserved and not referenced directory for operator reconciliation.
		return "", errSiteGeneration
	}
	return dir, nil
}

func writeNewSitePEM(ctx context.Context, c agentv1.AgentControlServiceClient, p, text string, mode uint32) error {
	request, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stream, err := c.WriteFile(request)
	if err != nil || stream == nil {
		return errSiteGeneration
	}
	if err = stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{
		Header: &agentv1.WriteFileHeader{Path: p, Mode: mode, Overwrite: false},
	}}); err != nil {
		return errSiteGeneration
	}
	if err = stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: []byte(text)}}); err != nil {
		return errSiteGeneration
	}
	reply, err := stream.CloseAndRecv()
	info := reply.GetInfo()
	if err != nil || request.Err() != nil || info == nil || info.GetPath() != p ||
		info.GetIsDir() || info.GetIsSymlink() || info.GetSize() != int64(len(text)) || info.GetMode()&0777 != mode {
		return errSiteGeneration
	}
	return nil
}

func overlapsCertTree(target, certRoot string) bool {
	target, certRoot = path.Clean(target), path.Clean(certRoot)
	within := func(dir, candidate string) bool {
		return dir == candidate || strings.HasPrefix(candidate, strings.TrimSuffix(dir, "/")+"/")
	}
	return within(target, certRoot) || within(certRoot, target)
}

func allowSiteRootRemoval(ctx context.Context, c agentv1.AgentControlServiceClient, root, certRoot string) bool {
	if !safePathRe.MatchString(root) || !safePathRe.MatchString(certRoot) ||
		root != path.Clean(root) || certRoot != path.Clean(certRoot) || overlapsCertTree(root, certRoot) {
		return false
	}
	// Even lexically unrelated paths can overlap through an intermediate
	// symbolic link. No mutation is allowed if either existing path does
	// not resolve to its exact configured spelling.
	const check = `set -eu
check_dir() { ( cd -P "$1" && [ "$(pwd -P)" = "$1" ] ); }
check_dir "$2"
if [ -e "$1" ] || [ -L "$1" ]; then check_dir "$1"; else check_dir "${1%/*}"; fi
`
	exit, ok := siteExit(ctx, c, []string{"/bin/sh", "-c", check, "opshub-site-remove-root", root, certRoot})
	return ok && exit == 0
}
