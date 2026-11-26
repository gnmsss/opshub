package docker

import (
	"context"
	"path"

	agentv1 "opshub/gen/opshub/agent/v1"
)

// ComposeUpManaged runs `docker compose -p <projectName> --project-directory <workDir> -f <workDir>/<composeFile> up -d`
// using the guarded EOF-confirmed execution path for online-edited Compose projects.
func ComposeUpManaged(ctx context.Context, c agentv1.AgentControlServiceClient, projectName, workDir, composeFile string, out func([]byte)) error {
	cfgFile := composeFile
	if !path.IsAbs(cfgFile) {
		cfgFile = path.Join(workDir, composeFile)
	}
	proj := &Project{
		Name:        projectName,
		WorkingDir:  workDir,
		ConfigFiles: []string{cfgFile},
	}
	run, err := PrepareGuardedCompose(ctx, c, proj)
	if err != nil {
		return err
	}
	return run(ctx, []string{"up", "-d"}, out)
}
