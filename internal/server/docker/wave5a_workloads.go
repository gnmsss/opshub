package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/metadata"

	agentv1 "opshub/gen/opshub/agent/v1"
)

const registryAuthMetadataKey = "x-registry-auth"

var (
	containerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	netVolNameRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	validRestarts   = map[string]bool{"": true, "no": true, "always": true, "unless-stopped": true, "on-failure": true}
	validNetDrivers = map[string]bool{"": true, "bridge": true, "overlay": true, "macvlan": true, "ipvlan": true, "host": true, "none": true}
)

var forbiddenHostBindPaths = []string{
	"/",
	"/etc/shadow",
	"/etc/passwd",
	"/etc/sudoers",
	"/etc/sudoers.d",
	"/etc/ssh",
	"/root/.ssh",
	"/proc",
	"/sys",
	"/boot",
}

// RegistryAuthHeader encodes Docker Engine's X-Registry-Auth header value.
func RegistryAuthHeader(serverAddress, username, password, email string) (string, error) {
	payload := map[string]string{
		"username":      username,
		"password":      password,
		"serveraddress": serverAddress,
	}
	if email != "" {
		payload["email"] = email
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(raw), nil
}

// OpenRaw sends a Docker Engine API request with explicit content type, raw body,
// and optional X-Registry-Auth header carried via gRPC metadata.
func (c Client) OpenRaw(ctx context.Context, method, reqPath, contentType string, body []byte, registryAuth string) (*Stream, error) {
	if registryAuth != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, registryAuthMetadataKey, registryAuth)
	}
	req := &agentv1.DockerRequest{
		Method:      method,
		Path:        reqPath,
		Body:        body,
		ContentType: contentType,
	}
	s, err := c.c.Docker(ctx, req)
	if err != nil {
		return nil, mapErr(err)
	}
	first, err := s.Recv()
	if err != nil {
		return nil, mapErr(err)
	}
	st := &Stream{Status: int(first.GetStatus()), ContentType: first.GetContentType(), first: first.GetData(), s: s}
	if st.Status >= 400 {
		b, _ := st.ReadAll()
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(b, &e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(b))
		}
		return nil, &APIError{Status: st.Status, Message: e.Message}
	}
	return st, nil
}

// PullWithAuth pulls an image, injecting an optional X-Registry-Auth header
// for private registries.
func (c Client) PullWithAuth(ctx context.Context, ref, registryAuth string, progress func(line string)) error {
	image, tag := SplitRef(ref)
	if image == "" {
		return fmt.Errorf("image required")
	}
	q := url.Values{"fromImage": {image}, "tag": {tag}}
	s, err := c.OpenRaw(ctx, http.MethodPost, "/images/create?"+q.Encode(), "", nil, registryAuth)
	if err != nil {
		return err
	}
	last := map[string]string{}
	return s.Lines(func(line []byte) error {
		var m struct {
			Status string `json:"status"`
			ID     string `json:"id"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(line, &m) != nil {
			return nil
		}
		if m.Error != "" {
			return &APIError{Status: 500, Message: m.Error}
		}
		if last[m.ID] == m.Status {
			return nil
		}
		last[m.ID] = m.Status
		if progress != nil {
			if m.ID != "" {
				progress(m.ID + ": " + m.Status)
			} else {
				progress(m.Status)
			}
		}
		return nil
	})
}

// ExportImage streams a Docker image tar archive from GET /images/{ref}/get.
func (c Client) ExportImage(ctx context.Context, ref string) (*Stream, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("image reference required")
	}
	return c.Open(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/get", nil)
}

// ImportImage loads a tar archive into the Docker Engine via POST /images/load.
func (c Client) ImportImage(ctx context.Context, tarBytes []byte) ([]string, error) {
	if len(tarBytes) == 0 {
		return nil, errors.New("image tar payload is empty")
	}
	s, err := c.OpenRaw(ctx, http.MethodPost, "/images/load?quiet=0", "application/x-tar", tarBytes, "")
	if err != nil {
		return nil, err
	}
	var lines []string
	err = s.Lines(func(line []byte) error {
		var m struct {
			Stream string `json:"stream"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(line, &m) == nil {
			if m.Error != "" {
				return &APIError{Status: 500, Message: m.Error}
			}
			if txt := strings.TrimSpace(m.Stream); txt != "" {
				lines = append(lines, txt)
			}
		}
		return nil
	})
	return lines, err
}

// ---- Single Container Create & Recreate ----

type PortMapping struct {
	HostIP        string `json:"host_ip,omitempty"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Protocol      string `json:"protocol,omitempty"` // tcp | udp
}

type CreateContainerRequest struct {
	Image         string            `json:"image"`
	Name          string            `json:"name,omitempty"`
	Ports         []PortMapping     `json:"ports,omitempty"`
	Env           []string          `json:"env,omitempty"`
	Binds         []string          `json:"binds,omitempty"`
	Network       string            `json:"network,omitempty"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
	CPULimit      float64           `json:"cpu_limit,omitempty"`
	MemoryLimitMB int64             `json:"memory_limit_mb,omitempty"`
	Cmd           []string          `json:"cmd,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	AutoStart     *bool             `json:"auto_start,omitempty"`
	PullImage     bool              `json:"pull_image,omitempty"`
}

type CreateContainerResult struct {
	ID       string   `json:"id"`
	Name     string   `json:"name,omitempty"`
	Started  bool     `json:"started"`
	Warnings []string `json:"warnings,omitempty"`
}

// ValidateBindMount rejects dangerous host bind mounts (e.g., /etc/shadow, /proc, /).
func ValidateBindMount(bind string) error {
	bind = strings.TrimSpace(bind)
	if bind == "" {
		return errors.New("挂载配置不能为空")
	}
	if strings.ContainsAny(bind, "\x00\r\n") {
		return errors.New("挂载配置包含非法控制字符")
	}
	parts := strings.Split(bind, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return fmt.Errorf("挂载格式无效 %q（应为 source:target[:ro|rw]）", bind)
	}
	src := strings.TrimSpace(parts[0])
	dst := strings.TrimSpace(parts[1])
	if src == "" || dst == "" || !strings.HasPrefix(dst, "/") {
		return fmt.Errorf("挂载目标路径必须是容器内绝对路径：%q", bind)
	}
	if len(parts) == 3 {
		mode := strings.TrimSpace(parts[2])
		if mode != "" && mode != "ro" && mode != "rw" && mode != "z" && mode != "Z" && mode != "ro,z" && mode != "rw,z" {
			return fmt.Errorf("不支持的挂载模式 %q", mode)
		}
	}
	// Host path bind check (named volumes don't start with '/').
	if strings.HasPrefix(src, "/") {
		cleaned := path.Clean(src)
		for _, blocked := range forbiddenHostBindPaths {
			if cleaned == blocked || (blocked != "/" && strings.HasPrefix(cleaned, blocked+"/")) {
				return fmt.Errorf("禁止挂载受保护宿主机路径：%s", cleaned)
			}
		}
	} else if !netVolNameRe.MatchString(src) {
		return fmt.Errorf("数据卷名称无效：%q", src)
	}
	return nil
}

func validateCreateContainerRequest(req *CreateContainerRequest) error {
	req.Image = strings.TrimSpace(req.Image)
	if req.Image == "" {
		return errors.New("镜像名称不能为空")
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name != "" && !containerNameRe.MatchString(req.Name) {
		return errors.New("容器名称只能包含字母、数字、点、下划线和短横线，且以字母或数字开头")
	}
	if !validRestarts[req.RestartPolicy] {
		return fmt.Errorf("不支持的重启策略 %q", req.RestartPolicy)
	}
	if req.CPULimit < 0 || req.CPULimit > 1024 {
		return errors.New("CPU 限额超出合法范围")
	}
	if req.MemoryLimitMB < 0 {
		return errors.New("内存限额不能为负数")
	}
	for _, p := range req.Ports {
		if p.ContainerPort < 1 || p.ContainerPort > 65535 || p.HostPort < 0 || p.HostPort > 65535 {
			return fmt.Errorf("端口映射无效（%d -> %d）", p.HostPort, p.ContainerPort)
		}
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto != "" && proto != "tcp" && proto != "udp" {
			return fmt.Errorf("不支持的协议 %q", p.Protocol)
		}
	}
	for _, e := range req.Env {
		if strings.ContainsAny(e, "\x00\r\n") {
			return errors.New("环境变量包含非法控制字符")
		}
	}
	for _, b := range req.Binds {
		if err := ValidateBindMount(b); err != nil {
			return err
		}
	}
	if req.Network != "" && !netVolNameRe.MatchString(req.Network) {
		return fmt.Errorf("网络名称无效 %q", req.Network)
	}
	return nil
}

func buildContainerCreatePayload(req CreateContainerRequest) map[string]any {
	exposedPorts := map[string]struct{}{}
	portBindings := map[string][]map[string]string{}
	for _, p := range req.Ports {
		proto := strings.ToLower(strings.TrimSpace(p.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		key := fmt.Sprintf("%d/%s", p.ContainerPort, proto)
		exposedPorts[key] = struct{}{}
		binding := map[string]string{}
		if p.HostIP != "" {
			binding["HostIp"] = p.HostIP
		}
		if p.HostPort > 0 {
			binding["HostPort"] = strconv.Itoa(p.HostPort)
		}
		portBindings[key] = append(portBindings[key], binding)
	}

	hostConfig := map[string]any{}
	if len(portBindings) > 0 {
		hostConfig["PortBindings"] = portBindings
	}
	if len(req.Binds) > 0 {
		hostConfig["Binds"] = req.Binds
	}
	if req.Network != "" {
		hostConfig["NetworkMode"] = req.Network
	}
	if req.RestartPolicy != "" {
		rp := map[string]any{"Name": req.RestartPolicy}
		if req.RestartPolicy == "on-failure" {
			rp["MaximumRetryCount"] = 5
		}
		hostConfig["RestartPolicy"] = rp
	}
	if req.CPULimit > 0 {
		hostConfig["NanoCpus"] = int64(req.CPULimit * 1e9)
	}
	if req.MemoryLimitMB > 0 {
		hostConfig["Memory"] = req.MemoryLimitMB * 1024 * 1024
	}

	payload := map[string]any{
		"Image":      req.Image,
		"HostConfig": hostConfig,
	}
	if len(req.Env) > 0 {
		payload["Env"] = req.Env
	}
	if len(req.Cmd) > 0 {
		payload["Cmd"] = req.Cmd
	}
	if len(req.Labels) > 0 {
		payload["Labels"] = req.Labels
	}
	if len(exposedPorts) > 0 {
		payload["ExposedPorts"] = exposedPorts
	}
	if req.Network != "" && req.Network != "host" && req.Network != "none" && req.Network != "bridge" {
		payload["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{
				req.Network: map[string]any{},
			},
		}
	}
	return payload
}

// CreateContainer creates (and optionally pulls + starts) a single container.
func (c Client) CreateContainer(ctx context.Context, req CreateContainerRequest, registryAuth string) (*CreateContainerResult, error) {
	if err := validateCreateContainerRequest(&req); err != nil {
		return nil, err
	}
	if req.PullImage {
		if err := c.PullWithAuth(ctx, req.Image, registryAuth, nil); err != nil {
			return nil, fmt.Errorf("拉取镜像失败：%w", err)
		}
	}
	createPath := "/containers/create"
	if req.Name != "" {
		createPath += "?name=" + url.QueryEscape(req.Name)
	}
	payload := buildContainerCreatePayload(req)
	var created struct {
		ID       string   `json:"Id"`
		Warnings []string `json:"Warnings"`
	}
	if err := c.Do(ctx, http.MethodPost, createPath, payload, &created); err != nil {
		return nil, err
	}
	autoStart := req.AutoStart == nil || *req.AutoStart
	res := &CreateContainerResult{
		ID:       created.ID,
		Name:     req.Name,
		Warnings: created.Warnings,
	}
	if autoStart {
		if err := c.ContainerAction(ctx, created.ID, "start"); err != nil {
			_ = c.RemoveContainer(ctx, created.ID, true, false)
			return nil, fmt.Errorf("启动新容器失败（已自动清理）：%w", err)
		}
		res.Started = true
	}
	return res, nil
}

// RecreateContainerRequest defines optional overrides when recreating an existing container.
type RecreateContainerRequest struct {
	Image         string            `json:"image,omitempty"`
	Env           []string          `json:"env,omitempty"`
	Ports         []PortMapping     `json:"ports,omitempty"`
	Binds         []string          `json:"binds,omitempty"`
	Network       string            `json:"network,omitempty"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
	CPULimit      *float64          `json:"cpu_limit,omitempty"`
	MemoryLimitMB *int64            `json:"memory_limit_mb,omitempty"`
	Cmd           []string          `json:"cmd,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
	PullImage     bool              `json:"pull_image,omitempty"`
}

type RecreateContainerResult struct {
	OldID      string `json:"old_id"`
	NewID      string `json:"new_id"`
	Name       string `json:"name"`
	Image      string `json:"image"`
	RolledBack bool   `json:"rolled_back"`
}

// RecreateContainer inspects an existing container, merges overrides while preserving
// mounts/volumes, swaps in the new container, and rolls back to the old container
// if creating or starting the replacement fails.
func (c Client) RecreateContainer(ctx context.Context, cid string, patch RecreateContainerRequest, registryAuth string) (*RecreateContainerResult, error) {
	raw, err := c.Inspect(ctx, cid)
	if err != nil {
		return nil, err
	}
	var insp struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
		Config struct {
			Image        string              `json:"Image"`
			Env          []string            `json:"Env"`
			Cmd          []string            `json:"Cmd"`
			Labels       map[string]string   `json:"Labels"`
			ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		} `json:"Config"`
		HostConfig struct {
			Binds         []string                       `json:"Binds"`
			NetworkMode   string                         `json:"NetworkMode"`
			PortBindings  map[string][]map[string]string `json:"PortBindings"`
			RestartPolicy struct {
				Name              string `json:"Name"`
				MaximumRetryCount int    `json:"MaximumRetryCount"`
			} `json:"RestartPolicy"`
			NanoCpus int64 `json:"NanoCpus"`
			Memory   int64 `json:"Memory"`
		} `json:"HostConfig"`
	}
	if err := json.Unmarshal(raw, &insp); err != nil {
		return nil, fmt.Errorf("解析容器配置失败：%w", err)
	}

	origName := strings.TrimPrefix(strings.TrimSpace(insp.Name), "/")
	targetImage := strings.TrimSpace(patch.Image)
	if targetImage == "" {
		targetImage = insp.Config.Image
	}
	if targetImage == "" {
		return nil, errors.New("无法确定容器镜像")
	}

	env := insp.Config.Env
	if patch.Env != nil {
		env = patch.Env
	}
	cmd := insp.Config.Cmd
	if patch.Cmd != nil {
		cmd = patch.Cmd
	}
	binds := insp.HostConfig.Binds
	if patch.Binds != nil {
		for _, b := range patch.Binds {
			if err := ValidateBindMount(b); err != nil {
				return nil, err
			}
		}
		binds = patch.Binds
	}
	network := insp.HostConfig.NetworkMode
	if patch.Network != "" {
		network = patch.Network
	}
	restartPolicy := insp.HostConfig.RestartPolicy.Name
	if patch.RestartPolicy != "" {
		if !validRestarts[patch.RestartPolicy] {
			return nil, fmt.Errorf("不支持的重启策略 %q", patch.RestartPolicy)
		}
		restartPolicy = patch.RestartPolicy
	}
	nanoCpus := insp.HostConfig.NanoCpus
	if patch.CPULimit != nil {
		if *patch.CPULimit < 0 || *patch.CPULimit > 1024 {
			return nil, errors.New("CPU 限额超出合法范围")
		}
		nanoCpus = int64(*patch.CPULimit * 1e9)
	}
	memBytes := insp.HostConfig.Memory
	if patch.MemoryLimitMB != nil {
		if *patch.MemoryLimitMB < 0 {
			return nil, errors.New("内存限额不能为负数")
		}
		memBytes = *patch.MemoryLimitMB * 1024 * 1024
	}
	labels := insp.Config.Labels
	if patch.Labels != nil {
		labels = patch.Labels
	}

	// Pull new image BEFORE touching the running container.
	if patch.PullImage {
		if err := c.PullWithAuth(ctx, targetImage, registryAuth, nil); err != nil {
			return nil, fmt.Errorf("拉取目标镜像失败（原容器未改动）：%w", err)
		}
	}

	hostConfig := map[string]any{
		"Binds":        binds,
		"NetworkMode":  network,
		"PortBindings": insp.HostConfig.PortBindings,
		"NanoCpus":     nanoCpus,
		"Memory":       memBytes,
	}
	exposedPorts := insp.Config.ExposedPorts
	if patch.Ports != nil {
		exposedPorts = map[string]struct{}{}
		portBindings := map[string][]map[string]string{}
		for _, p := range patch.Ports {
			if p.ContainerPort < 1 || p.ContainerPort > 65535 || p.HostPort < 0 || p.HostPort > 65535 {
				return nil, fmt.Errorf("端口映射无效（%d -> %d）", p.HostPort, p.ContainerPort)
			}
			proto := strings.ToLower(strings.TrimSpace(p.Protocol))
			if proto == "" {
				proto = "tcp"
			}
			key := fmt.Sprintf("%d/%s", p.ContainerPort, proto)
			exposedPorts[key] = struct{}{}
			binding := map[string]string{}
			if p.HostIP != "" {
				binding["HostIp"] = p.HostIP
			}
			if p.HostPort > 0 {
				binding["HostPort"] = strconv.Itoa(p.HostPort)
			}
			portBindings[key] = append(portBindings[key], binding)
		}
		hostConfig["PortBindings"] = portBindings
	}
	if restartPolicy != "" {
		rp := map[string]any{"Name": restartPolicy}
		if restartPolicy == "on-failure" {
			rp["MaximumRetryCount"] = 5
		}
		hostConfig["RestartPolicy"] = rp
	}

	payload := map[string]any{
		"Image":        targetImage,
		"Env":          env,
		"Cmd":          cmd,
		"Labels":       labels,
		"ExposedPorts": exposedPorts,
		"HostConfig":   hostConfig,
	}
	if network != "" && network != "host" && network != "none" && network != "bridge" {
		payload["NetworkingConfig"] = map[string]any{
			"EndpointsConfig": map[string]any{
				network: map[string]any{},
			},
		}
	}

	// Step 1: rename old container so the replacement can claim origName cleanly.
	backupName := fmt.Sprintf("%s-opshub-prev-%d", origName, time.Now().Unix())
	renamed := false
	if origName != "" {
		if err := c.Do(ctx, http.MethodPost, "/containers/"+url.PathEscape(cid)+"/rename?name="+url.QueryEscape(backupName), nil, nil); err != nil {
			return nil, fmt.Errorf("重命名旧容器失败（未变更）：%w", err)
		}
		renamed = true
	}

	rollback := func(newID string) {
		if newID != "" {
			_ = c.RemoveContainer(ctx, newID, true, false)
		}
		if renamed {
			_ = c.Do(ctx, http.MethodPost, "/containers/"+url.PathEscape(cid)+"/rename?name="+url.QueryEscape(origName), nil, nil)
		}
		if insp.State.Running {
			_ = c.ContainerAction(ctx, cid, "start")
		}
	}

	// Step 2: stop old container so ports don't collide.
	if insp.State.Running {
		if err := c.ContainerAction(ctx, cid, "stop"); err != nil {
			rollback("")
			return nil, fmt.Errorf("停止旧容器失败（已回滚名称）：%w", err)
		}
	}

	// Step 3: create replacement container.
	createPath := "/containers/create"
	if origName != "" {
		createPath += "?name=" + url.QueryEscape(origName)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := c.Do(ctx, http.MethodPost, createPath, payload, &created); err != nil {
		rollback("")
		return nil, fmt.Errorf("创建新容器失败（已自动回滚至原容器）：%w", err)
	}

	// Step 4: start replacement container.
	if err := c.ContainerAction(ctx, created.ID, "start"); err != nil {
		rollback(created.ID)
		return nil, fmt.Errorf("启动新容器失败（已自动回滚至原容器）：%w", err)
	}

	// Step 5: remove old container WITHOUT removing volumes (v=0).
	_ = c.RemoveContainer(ctx, cid, true, false)

	return &RecreateContainerResult{
		OldID:      cid,
		NewID:      created.ID,
		Name:       origName,
		Image:      targetImage,
		RolledBack: false,
	}, nil
}

// ---- Docker Networks ----

type Network struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Scope      string            `json:"scope"`
	Internal   bool              `json:"internal"`
	Attachable bool              `json:"attachable"`
	EnableIPv6 bool              `json:"enable_ipv6"`
	Subnet     string            `json:"subnet,omitempty"`
	Gateway    string            `json:"gateway,omitempty"`
	Created    string            `json:"created,omitempty"`
	Containers []string          `json:"containers"`
	Labels     map[string]string `json:"labels"`
}

type CreateNetworkRequest struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver,omitempty"` // bridge | overlay | macvlan | ipvlan
	Subnet     string            `json:"subnet,omitempty"`
	Gateway    string            `json:"gateway,omitempty"`
	Internal   bool              `json:"internal,omitempty"`
	Attachable bool              `json:"attachable,omitempty"`
	EnableIPv6 bool              `json:"enable_ipv6,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

func (c Client) Networks(ctx context.Context) ([]Network, error) {
	var raw []struct {
		ID         string `json:"Id"`
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Scope      string `json:"Scope"`
		Internal   bool   `json:"Internal"`
		Attachable bool   `json:"Attachable"`
		EnableIPv6 bool   `json:"EnableIPv6"`
		Created    string `json:"Created"`
		IPAM       struct {
			Config []struct {
				Subnet  string `json:"Subnet"`
				Gateway string `json:"Gateway"`
			} `json:"Config"`
		} `json:"IPAM"`
		Containers map[string]struct {
			Name string `json:"Name"`
		} `json:"Containers"`
		Labels map[string]string `json:"Labels"`
	}
	if err := c.Do(ctx, http.MethodGet, "/networks", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Network, 0, len(raw))
	for _, r := range raw {
		var subnet, gw string
		if len(r.IPAM.Config) > 0 {
			subnet = r.IPAM.Config[0].Subnet
			gw = r.IPAM.Config[0].Gateway
		}
		cts := make([]string, 0, len(r.Containers))
		for id, ct := range r.Containers {
			if ct.Name != "" {
				cts = append(cts, ct.Name)
			} else {
				cts = append(cts, id[:min(12, len(id))])
			}
		}
		if r.Labels == nil {
			r.Labels = map[string]string{}
		}
		out = append(out, Network{
			ID:         r.ID,
			Name:       r.Name,
			Driver:     r.Driver,
			Scope:      r.Scope,
			Internal:   r.Internal,
			Attachable: r.Attachable,
			EnableIPv6: r.EnableIPv6,
			Subnet:     subnet,
			Gateway:    gw,
			Created:    r.Created,
			Containers: cts,
			Labels:     r.Labels,
		})
	}
	return out, nil
}

func (c Client) CreateNetwork(ctx context.Context, req CreateNetworkRequest) (string, error) {
	req.Name = strings.TrimSpace(req.Name)
	if !netVolNameRe.MatchString(req.Name) {
		return "", errors.New("网络名称无效")
	}
	driver := strings.TrimSpace(req.Driver)
	if driver == "" {
		driver = "bridge"
	}
	if !validNetDrivers[driver] {
		return "", fmt.Errorf("不支持的网络驱动 %q", driver)
	}
	payload := map[string]any{
		"Name":       req.Name,
		"Driver":     driver,
		"CheckDuplicate": true,
		"Internal":   req.Internal,
		"Attachable": req.Attachable,
		"EnableIPv6": req.EnableIPv6,
	}
	if len(req.Labels) > 0 {
		payload["Labels"] = req.Labels
	}
	if strings.TrimSpace(req.Subnet) != "" || strings.TrimSpace(req.Gateway) != "" {
		cfg := map[string]string{}
		if strings.TrimSpace(req.Subnet) != "" {
			cfg["Subnet"] = strings.TrimSpace(req.Subnet)
		}
		if strings.TrimSpace(req.Gateway) != "" {
			cfg["Gateway"] = strings.TrimSpace(req.Gateway)
		}
		payload["IPAM"] = map[string]any{
			"Driver": "default",
			"Config": []map[string]string{cfg},
		}
	}
	var res struct {
		ID string `json:"Id"`
	}
	if err := c.Do(ctx, http.MethodPost, "/networks/create", payload, &res); err != nil {
		return "", err
	}
	return res.ID, nil
}

func (c Client) RemoveNetwork(ctx context.Context, nid string) error {
	nid = strings.TrimSpace(nid)
	if nid == "" {
		return errors.New("网络 ID 不能为空")
	}
	return c.Do(ctx, http.MethodDelete, "/networks/"+url.PathEscape(nid), nil, nil)
}

// ---- Docker Volumes ----

type Volume struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver"`
	Mountpoint string            `json:"mountpoint"`
	Scope      string            `json:"scope"`
	CreatedAt  string            `json:"created_at,omitempty"`
	Labels     map[string]string `json:"labels"`
	UsageSize  int64             `json:"usage_size,omitempty"`
	RefCount   int64             `json:"ref_count"`
	InUse      bool              `json:"in_use"`
}

type CreateVolumeRequest struct {
	Name       string            `json:"name"`
	Driver     string            `json:"driver,omitempty"`
	DriverOpts map[string]string `json:"driver_opts,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

type PruneVolumesResult struct {
	VolumesDeleted []string `json:"volumes_deleted"`
	SpaceReclaimed int64    `json:"space_reclaimed"`
}

func (c Client) Volumes(ctx context.Context) ([]Volume, error) {
	var raw struct {
		Volumes []struct {
			Name       string            `json:"Name"`
			Driver     string            `json:"Driver"`
			Mountpoint string            `json:"Mountpoint"`
			Scope      string            `json:"Scope"`
			CreatedAt  string            `json:"CreatedAt"`
			Labels     map[string]string `json:"Labels"`
			UsageData  *struct {
				Size     int64 `json:"Size"`
				RefCount int64 `json:"RefCount"`
			} `json:"UsageData"`
		} `json:"Volumes"`
	}
	if err := c.Do(ctx, http.MethodGet, "/volumes", nil, &raw); err != nil {
		return nil, err
	}
	out := make([]Volume, 0, len(raw.Volumes))
	for _, r := range raw.Volumes {
		labels := r.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		v := Volume{
			Name:       r.Name,
			Driver:     r.Driver,
			Mountpoint: r.Mountpoint,
			Scope:      r.Scope,
			CreatedAt:  r.CreatedAt,
			Labels:     labels,
		}
		if r.UsageData != nil {
			v.UsageSize = r.UsageData.Size
			v.RefCount = r.UsageData.RefCount
			v.InUse = r.UsageData.RefCount > 0
		}
		out = append(out, v)
	}
	return out, nil
}

func (c Client) CreateVolume(ctx context.Context, req CreateVolumeRequest) (*Volume, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name != "" && !netVolNameRe.MatchString(req.Name) {
		return nil, errors.New("数据卷名称无效")
	}
	driver := strings.TrimSpace(req.Driver)
	if driver == "" {
		driver = "local"
	}
	payload := map[string]any{
		"Name":   req.Name,
		"Driver": driver,
	}
	if len(req.DriverOpts) > 0 {
		payload["DriverOpts"] = req.DriverOpts
	}
	if len(req.Labels) > 0 {
		payload["Labels"] = req.Labels
	}
	var raw struct {
		Name       string            `json:"Name"`
		Driver     string            `json:"Driver"`
		Mountpoint string            `json:"Mountpoint"`
		Scope      string            `json:"Scope"`
		CreatedAt  string            `json:"CreatedAt"`
		Labels     map[string]string `json:"Labels"`
	}
	if err := c.Do(ctx, http.MethodPost, "/volumes/create", payload, &raw); err != nil {
		return nil, err
	}
	if raw.Labels == nil {
		raw.Labels = map[string]string{}
	}
	return &Volume{
		Name:       raw.Name,
		Driver:     raw.Driver,
		Mountpoint: raw.Mountpoint,
		Scope:      raw.Scope,
		CreatedAt:  raw.CreatedAt,
		Labels:     raw.Labels,
	}, nil
}

func (c Client) RemoveVolume(ctx context.Context, name string, force bool) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("数据卷名称不能为空")
	}
	q := ""
	if force {
		q = "?force=1"
	}
	return c.Do(ctx, http.MethodDelete, "/volumes/"+url.PathEscape(name)+q, nil, nil)
}

func (c Client) PruneVolumes(ctx context.Context, all ...bool) (*PruneVolumesResult, error) {
	var raw struct {
		VolumesDeleted []string `json:"VolumesDeleted"`
		SpaceReclaimed int64    `json:"SpaceReclaimed"`
	}
	endpoint := "/volumes/prune"
	if len(all) > 0 && all[0] {
		endpoint += "?filters=" + url.QueryEscape(`{"all":["true"]}`)
	}
	if err := c.Do(ctx, http.MethodPost, endpoint, nil, &raw); err != nil {
		return nil, err
	}
	if raw.VolumesDeleted == nil {
		raw.VolumesDeleted = []string{}
	}
	return &PruneVolumesResult{
		VolumesDeleted: raw.VolumesDeleted,
		SpaceReclaimed: raw.SpaceReclaimed,
	}, nil
}
