package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"opshub/internal/modules/container/domain"
	nodedomain "opshub/internal/modules/node/domain"
	platformsecret "opshub/internal/platform/secret"
)

// ComposeCreateInput specifies parameters for online Compose project creation.
type ComposeCreateInput struct {
	OrgID       string
	ServerID    string
	Name        string
	WorkDir     string
	ComposeFile string
	ComposeYAML string
	EnvContent  string
	Deploy      bool
}

// ComposeUpdateInput specifies parameters for online Compose project editing.
type ComposeUpdateInput struct {
	OrgID            string
	ServerID         string
	Project          string
	ComposeYAML      string
	EnvContent       *string
	ExpectedRevision int
	Redeploy         bool
}

// RevisionConflictError carries the current revision so HTTP handlers can include
// it in 409 CONFLICT error details.
type RevisionConflictError struct {
	Expected int
	Current  int
}

func (e *RevisionConflictError) Error() string {
	return fmt.Sprintf("compose project revision conflict: expected %d, current %d", e.Expected, e.Current)
}

func (e *RevisionConflictError) Unwrap() error {
	return domain.ErrComposeRevisionConflict
}

// ComposeService manages online creation, reading, and optimistic-locked editing
// of Docker Compose projects with EncryptBound .env secrets at rest.
type ComposeService struct {
	repo     domain.ComposeRepository
	executor nodedomain.NodeExecutor
	runner   domain.ComposeRunner
	box      *platformsecret.Box
	now      func() time.Time

	lockMu sync.Mutex
	locks  map[string]*sync.Mutex
}

// NewComposeService constructs a ComposeService.
func NewComposeService(
	repo domain.ComposeRepository,
	executor nodedomain.NodeExecutor,
	runner domain.ComposeRunner,
	box *platformsecret.Box,
) *ComposeService {
	return &ComposeService{
		repo:     repo,
		executor: executor,
		runner:   runner,
		box:      box,
		now:      time.Now,
		locks:    make(map[string]*sync.Mutex),
	}
}

func (s *ComposeService) projectLock(serverID, name string) *sync.Mutex {
	key := serverID + ":" + name
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	m, ok := s.locks[key]
	if !ok {
		m = &sync.Mutex{}
		s.locks[key] = m
	}
	return m
}

func newComposeID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "cmp_" + hex.EncodeToString(b[:])
}

// ensureWorkDir creates workDir and any missing non-root parent directories via
// the NodeExecutor's single-level MakeDir RPC (preserving agent protected-path
// checks on every segment) while treating AlreadyExists as success.
func (s *ComposeService) ensureWorkDir(ctx context.Context, serverID, dir string) error {
	clean := path.Clean(dir)
	if clean == "/" || clean == "." || clean == "" {
		return nil
	}
	err := s.executor.MakeDir(ctx, serverID, clean)
	if err == nil || status.Code(err) == codes.AlreadyExists {
		return nil
	}
	if status.Code(err) == codes.NotFound {
		parent := path.Dir(clean)
		if parent != clean && parent != "/" && parent != "." {
			if perr := s.ensureWorkDir(ctx, serverID, parent); perr != nil {
				return perr
			}
			err = s.executor.MakeDir(ctx, serverID, clean)
			if err == nil || status.Code(err) == codes.AlreadyExists {
				return nil
			}
		}
	}
	return err
}

func (s *ComposeService) encryptEnv(projectID string, revision, keyVersion int, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	if s.box == nil {
		return "", errors.New("secret box unavailable for .env encryption")
	}
	aad, err := platformsecret.FormatAAD("compose_projects", projectID, "env_enc", int64(revision))
	if err != nil {
		return "", err
	}
	return s.box.EncryptBound(keyVersion, aad, []byte(plaintext))
}

func (s *ComposeService) decryptEnv(projectID string, revision int, ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	if s.box == nil {
		return "", errors.New("secret box unavailable for .env decryption")
	}
	aad, err := platformsecret.FormatAAD("compose_projects", projectID, "env_enc", int64(revision))
	if err != nil {
		return "", err
	}
	plain, err := s.box.DecryptBound(aad, ciphertext)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// CreateProject validates input, atomically creates docker-compose.yml (+ optional .env)
// on the target host, persists encrypted metadata, and optionally runs `docker compose up -d`.
func (s *ComposeService) CreateProject(ctx context.Context, in ComposeCreateInput, out func([]byte)) (*domain.ComposeProject, error) {
	orgID := in.OrgID
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(in.ServerID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	name, err := domain.ValidateProjectName(in.Name)
	if err != nil {
		return nil, err
	}
	workDir, err := domain.ValidateWorkDir(in.WorkDir)
	if err != nil {
		return nil, err
	}
	composeFile, err := domain.ValidateComposeFilename(in.ComposeFile)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateComposeYAML(in.ComposeYAML); err != nil {
		return nil, err
	}
	if err := domain.ValidateEnvContent(in.EnvContent); err != nil {
		return nil, err
	}
	if s.executor == nil {
		return nil, errors.New("node executor unavailable")
	}

	mu := s.projectLock(in.ServerID, name)
	mu.Lock()
	defer mu.Unlock()

	if _, err := s.repo.GetByName(ctx, orgID, in.ServerID, name); err == nil {
		return nil, fmt.Errorf("%w: project %q already exists on server %s", domain.ErrComposeAlreadyExists, name, in.ServerID)
	} else if !errors.Is(err, domain.ErrComposeNotFound) {
		return nil, err
	}

	projID := newComposeID()
	keyVersion := 1
	if s.box != nil && s.box.CurrentKeyVersion() > 0 {
		keyVersion = s.box.CurrentKeyVersion()
	}
	envEnc, err := s.encryptEnv(projID, 1, keyVersion, in.EnvContent)
	if err != nil {
		return nil, err
	}

	if err := s.ensureWorkDir(ctx, in.ServerID, workDir); err != nil {
		return nil, fmt.Errorf("create compose work_dir %s: %w", workDir, err)
	}
	composePath := path.Join(workDir, composeFile)
	if _, err := s.executor.WriteFile(ctx, in.ServerID, composePath, []byte(in.ComposeYAML), 0o644, false); err != nil {
		if status.Code(err) == codes.AlreadyExists {
			return nil, fmt.Errorf("%w: %s already exists on host", domain.ErrComposeAlreadyExists, composePath)
		}
		return nil, fmt.Errorf("write %s: %w", composePath, err)
	}
	if in.EnvContent != "" {
		envPath := path.Join(workDir, ".env")
		if _, err := s.executor.WriteFile(ctx, in.ServerID, envPath, []byte(in.EnvContent), 0o600, true); err != nil {
			return nil, fmt.Errorf("write %s: %w", envPath, err)
		}
	}

	nowUnix := s.now().UTC().Unix()
	proj := &domain.ComposeProject{
		ID:          projID,
		OrgID:       orgID,
		ServerID:    in.ServerID,
		Name:        name,
		WorkDir:     workDir,
		ComposeFile: composeFile,
		EnvEnc:      envEnc,
		Revision:    1,
		KeyVersion:  keyVersion,
		CreatedAt:   nowUnix,
		UpdatedAt:   nowUnix,
	}
	if err := s.repo.Create(ctx, proj); err != nil {
		return nil, err
	}

	if in.Deploy && s.runner != nil {
		if err := s.runner.UpDetached(ctx, in.ServerID, proj.Name, proj.WorkDir, proj.ComposeFile, out); err != nil {
			return proj, err
		}
	}
	return proj, nil
}

// GetProjectFiles reads live docker-compose.yml and .env (with masked projection)
// from the host and/or encrypted store metadata.
func (s *ComposeService) GetProjectFiles(ctx context.Context, orgID, serverID, projectName string, maskOnly bool) (*domain.ComposeFilesView, error) {
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(serverID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	name, err := domain.ValidateProjectName(projectName)
	if err != nil {
		return nil, err
	}
	if s.executor == nil {
		return nil, errors.New("node executor unavailable")
	}

	proj, err := s.repo.GetByName(ctx, orgID, serverID, name)
	managed := true
	var workDir, composeFile string
	if errors.Is(err, domain.ErrComposeNotFound) {
		managed = false
		if s.runner == nil {
			return nil, domain.ErrComposeNotFound
		}
		workDir, composeFile, err = s.runner.DiscoverProject(ctx, serverID, name)
		if err != nil {
			return nil, domain.ErrComposeNotFound
		}
	} else if err != nil {
		return nil, err
	} else {
		workDir = proj.WorkDir
		composeFile = proj.ComposeFile
	}

	composePath := composeFile
	if !path.IsAbs(composePath) {
		composePath = path.Join(workDir, composeFile)
	}
	yamlBytes, _, err := s.executor.ReadFile(ctx, serverID, composePath, domain.MaxComposeYAMLSize)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, domain.ErrComposeNotFound
		}
		return nil, fmt.Errorf("read %s: %w", composePath, err)
	}

	envPath := path.Join(workDir, ".env")
	var envContent string
	envBytes, _, envErr := s.executor.ReadFile(ctx, serverID, envPath, domain.MaxComposeEnvSize)
	if envErr == nil {
		envContent = string(envBytes)
	} else if managed && proj.EnvEnc != "" {
		if dec, decErr := s.decryptEnv(proj.ID, proj.Revision, proj.EnvEnc); decErr == nil {
			envContent = dec
		}
	}

	masked, keys := domain.MaskEnvContent(envContent)
	returnedEnv := envContent
	if maskOnly {
		returnedEnv = masked
	}

	view := &domain.ComposeFilesView{
		Project:     name,
		ServerID:    serverID,
		WorkDir:     workDir,
		ComposeFile: path.Base(composePath),
		ComposeYAML: string(yamlBytes),
		EnvContent:  returnedEnv,
		EnvMasked:   masked,
		EnvKeys:     keys,
		Managed:     managed,
	}
	if managed && proj != nil {
		view.Revision = proj.Revision
		view.UpdatedAt = proj.UpdatedAt
	}
	return view, nil
}

// UpdateProjectFiles validates YAML, enforces optimistic revision matching (409 on stale),
// atomically updates docker-compose.yml & .env on host, increments revision with re-bound
// EncryptBound ciphertext, and optionally runs `docker compose up -d`.
func (s *ComposeService) UpdateProjectFiles(ctx context.Context, in ComposeUpdateInput, out func([]byte)) (*domain.ComposeProject, error) {
	orgID := in.OrgID
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(in.ServerID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	name, err := domain.ValidateProjectName(in.Project)
	if err != nil {
		return nil, err
	}
	if err := domain.ValidateComposeYAML(in.ComposeYAML); err != nil {
		return nil, err
	}
	if in.EnvContent != nil {
		if err := domain.ValidateEnvContent(*in.EnvContent); err != nil {
			return nil, err
		}
	}
	if s.executor == nil {
		return nil, errors.New("node executor unavailable")
	}

	mu := s.projectLock(in.ServerID, name)
	mu.Lock()
	defer mu.Unlock()

	proj, err := s.repo.GetByName(ctx, orgID, in.ServerID, name)
	if err != nil {
		return nil, err
	}
	if in.ExpectedRevision <= 0 || in.ExpectedRevision != proj.Revision {
		return nil, &RevisionConflictError{
			Expected: in.ExpectedRevision,
			Current:  proj.Revision,
		}
	}

	var plainEnv string
	if in.EnvContent != nil {
		plainEnv = *in.EnvContent
	} else if proj.EnvEnc != "" {
		plainEnv, err = s.decryptEnv(proj.ID, proj.Revision, proj.EnvEnc)
		if err != nil {
			return nil, fmt.Errorf("decrypt existing .env: %w", err)
		}
	}

	nextRev := proj.Revision + 1
	keyVersion := proj.KeyVersion
	if s.box != nil && s.box.CurrentKeyVersion() > 0 {
		keyVersion = s.box.CurrentKeyVersion()
	}
	newEnvEnc, err := s.encryptEnv(proj.ID, nextRev, keyVersion, plainEnv)
	if err != nil {
		return nil, err
	}

	composePath := path.Join(proj.WorkDir, proj.ComposeFile)
	if _, err := s.executor.WriteFile(ctx, in.ServerID, composePath, []byte(in.ComposeYAML), 0o644, true); err != nil {
		return nil, fmt.Errorf("write %s: %w", composePath, err)
	}
	if in.EnvContent != nil {
		envPath := path.Join(proj.WorkDir, ".env")
		if _, err := s.executor.WriteFile(ctx, in.ServerID, envPath, []byte(*in.EnvContent), 0o600, true); err != nil {
			return nil, fmt.Errorf("write %s: %w", envPath, err)
		}
	}

	updated := *proj
	updated.EnvEnc = newEnvEnc
	updated.Revision = nextRev
	updated.KeyVersion = keyVersion
	updated.UpdatedAt = s.now().UTC().Unix()

	if err := s.repo.UpdateWithRevision(ctx, &updated, in.ExpectedRevision); err != nil {
		if errors.Is(err, domain.ErrComposeRevisionConflict) {
			currentRev := proj.Revision
			if latest, gerr := s.repo.GetByName(ctx, orgID, in.ServerID, name); gerr == nil {
				currentRev = latest.Revision
			}
			return nil, &RevisionConflictError{Expected: in.ExpectedRevision, Current: currentRev}
		}
		return nil, err
	}

	if in.Redeploy && s.runner != nil {
		if err := s.runner.UpDetached(ctx, in.ServerID, updated.Name, updated.WorkDir, updated.ComposeFile, out); err != nil {
			return &updated, err
		}
	}
	return &updated, nil
}

// ListProjectsByServer lists all persisted managed Compose projects for a server.
func (s *ComposeService) ListProjectsByServer(ctx context.Context, orgID, serverID string) ([]*domain.ComposeProject, error) {
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(serverID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	return s.repo.ListByServer(ctx, orgID, serverID)
}

// GetProject returns a single persisted managed Compose project by server and name.
func (s *ComposeService) GetProject(ctx context.Context, orgID, serverID, projectName string) (*domain.ComposeProject, error) {
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(serverID) {
		return nil, fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	name, err := domain.ValidateProjectName(projectName)
	if err != nil {
		return nil, err
	}
	return s.repo.GetByName(ctx, orgID, serverID, name)
}

// DeleteProject removes a persisted managed Compose project metadata record.
func (s *ComposeService) DeleteProject(ctx context.Context, orgID, serverID, projectName string) error {
	if orgID == "" {
		orgID = "default"
	}
	if !nodedomain.ValidServerID(serverID) {
		return fmt.Errorf("%w: invalid server_id", domain.ErrComposeInvalidInput)
	}
	name, err := domain.ValidateProjectName(projectName)
	if err != nil {
		return err
	}
	mu := s.projectLock(serverID, name)
	mu.Lock()
	defer mu.Unlock()
	return s.repo.Delete(ctx, orgID, serverID, name)
}
