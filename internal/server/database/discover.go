package database

import (
	"context"
	"encoding/json"
	"strings"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/server/docker"
)

// Candidate is a database container that could be managed.
type Candidate struct {
	Container   string `json:"container"`
	Image       string `json:"image"`
	Type        string `json:"type"`
	State       string `json:"state"`
	Username    string `json:"username"`
	HasPassword bool   `json:"has_password"` // a password was found in the container config
	Managed     bool   `json:"managed"`      // already registered
}

// DetectType maps an image name to a database type ("" if none).
func DetectType(image string) string {
	name := strings.ToLower(image)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	name, _, _ = strings.Cut(name, ":")
	switch {
	case strings.Contains(name, "mysql"), strings.Contains(name, "mariadb"), strings.Contains(name, "percona"):
		return "mysql"
	case strings.Contains(name, "postgres"), strings.Contains(name, "postgis"), strings.Contains(name, "timescale"):
		return "postgres"
	case strings.Contains(name, "redis"), strings.Contains(name, "valkey"):
		return "redis"
	case strings.Contains(name, "mongo"):
		return "mongodb"
	}
	return ""
}

// Credentials reads the admin user and password a database container was
// started with (environment variables, or redis --requirepass).
func Credentials(ctx context.Context, ctrl agentv1.AgentControlServiceClient, container, typ string) (user, password string, err error) {
	raw, err := docker.New(ctrl).Inspect(ctx, container)
	if err != nil {
		return "", "", err
	}
	var info struct {
		Config struct {
			Env []string
			Cmd []string
		}
	}
	_ = json.Unmarshal(raw, &info)
	env := map[string]string{}
	for _, kv := range info.Config.Env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	switch typ {
	case "mysql":
		user = "root"
		password = env["MYSQL_ROOT_PASSWORD"]
		if password == "" {
			password = env["MARIADB_ROOT_PASSWORD"]
		}
	case "postgres":
		user = env["POSTGRES_USER"]
		if user == "" {
			user = "postgres"
		}
		password = env["POSTGRES_PASSWORD"]
	case "redis":
		password = env["REDIS_PASSWORD"]
		for i, a := range info.Config.Cmd {
			if a == "--requirepass" && i+1 < len(info.Config.Cmd) {
				password = info.Config.Cmd[i+1]
			}
		}
	case "mongodb":
		user = env["MONGO_INITDB_ROOT_USERNAME"]
		password = env["MONGO_INITDB_ROOT_PASSWORD"]
	}
	return user, password, nil
}

// Discover lists database containers on a server. registered holds
// container names already managed.
func Discover(ctx context.Context, ctrl agentv1.AgentControlServiceClient, registered map[string]bool) ([]Candidate, error) {
	cs, err := docker.New(ctrl).Containers(ctx)
	if err != nil {
		return nil, err
	}
	out := []Candidate{}
	for _, c := range cs {
		typ := DetectType(c.Image)
		if typ == "" {
			continue
		}
		cand := Candidate{Container: c.Name, Image: c.Image, Type: typ, State: c.State, Managed: registered[c.Name]}
		if user, pw, err := Credentials(ctx, ctrl, c.Name, typ); err == nil {
			cand.Username, cand.HasPassword = user, pw != ""
		}
		out = append(out, cand)
	}
	return out, nil
}
