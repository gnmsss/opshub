package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	"opshub/internal/platform/ha"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/hub"
)

// maxEditSize is the largest file the online editor will open.
const maxEditSize = 2 << 20

type fileView struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"` // octal, e.g. "755"
	ModeString string `json:"mode_string"`
	ModTime    int64  `json:"mod_time"`
	IsDir      bool   `json:"is_dir"`
	IsSymlink  bool   `json:"is_symlink"`
	LinkTarget string `json:"link_target,omitempty"`
	Owner      string `json:"owner"`
	Group      string `json:"group"`
}

func toFileView(f *agentv1.FileInfo) fileView {
	return fileView{
		Name:       f.GetName(),
		Path:       f.GetPath(),
		Size:       f.GetSize(),
		Mode:       strconv.FormatUint(uint64(f.GetMode()), 8),
		ModeString: f.GetModeString(),
		ModTime:    f.GetModTime(),
		IsDir:      f.GetIsDir(),
		IsSymlink:  f.GetIsSymlink(),
		LinkTarget: f.GetLinkTarget(),
		Owner:      f.GetOwner(),
		Group:      f.GetGroup(),
	}
}

// agentErr translates errors from agent calls into HTTP responses.
func agentErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ha.ErrAgentReconnecting) {
		httpkit.WriteError(w, nil, httpkit.AgentReconnecting(""))
		return
	}
	if errors.Is(err, hub.ErrOffline) || errors.Is(err, hub.ErrNoControl) {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	st := status.Convert(err)
	code, prefix := http.StatusInternalServerError, "操作失败"
	switch st.Code() {
	case codes.NotFound:
		code, prefix = http.StatusNotFound, "文件或目录不存在"
	case codes.PermissionDenied:
		code, prefix = http.StatusForbidden, "权限不足"
	case codes.AlreadyExists:
		code, prefix = http.StatusConflict, "目标已存在"
	case codes.InvalidArgument, codes.FailedPrecondition:
		code, prefix = http.StatusBadRequest, "请求无效"
	case codes.Unavailable, codes.Canceled, codes.Aborted:
		code, prefix = http.StatusServiceUnavailable, "与服务器的连接中断"
	}
	writeErr(w, code, prefix+"："+st.Message())
}

func (a *API) control(w http.ResponseWriter, r *http.Request) (agentv1.AgentControlServiceClient, bool) {
	c, err := a.agentRouter().DialControl(r.Context(), r.PathValue("id"))
	if err != nil {
		agentErr(w, err)
		return nil, false
	}
	return c, true
}

func (a *API) auditFile(r *http.Request, op string, args ...any) {
	a.log.Info("file "+op, append([]any{"server", r.PathValue("id"), "user", userFrom(r.Context()).Username}, args...)...)
}

func (a *API) listFiles(w http.ResponseWriter, r *http.Request) {
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	resp, err := c.ListDir(r.Context(), &agentv1.ListDirRequest{Path: r.URL.Query().Get("path")})
	if err != nil {
		agentErr(w, err)
		return
	}
	entries := make([]fileView, 0, len(resp.GetEntries()))
	for _, e := range resp.GetEntries() {
		entries = append(entries, toFileView(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": resp.GetPath(), "entries": entries})
}

func (a *API) readFileContent(w http.ResponseWriter, r *http.Request) {
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	stream, err := c.ReadFile(r.Context(), &agentv1.ReadFileRequest{Path: r.URL.Query().Get("path"), MaxSize: maxEditSize})
	if err != nil {
		agentErr(w, err)
		return
	}
	var buf bytes.Buffer
	var info *agentv1.FileInfo
	for {
		m, err := stream.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			if status.Code(err) == codes.FailedPrecondition {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("文件超过 %d MB 或不是普通文件，无法在线编辑，请下载后查看", maxEditSize>>20))
				return
			}
			agentErr(w, err)
			return
		}
		if m.GetInfo() != nil {
			info = m.GetInfo()
		}
		buf.Write(m.GetData())
	}
	data := buf.Bytes()
	if bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		writeErr(w, http.StatusBadRequest, "二进制文件不支持在线编辑，请下载后查看")
		return
	}
	if !utf8.Valid(data) {
		writeErr(w, http.StatusBadRequest, "文件不是 UTF-8 编码，暂不支持在线编辑")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"info": toFileView(info), "content": string(data)})
}

func (a *API) writeFileContent(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
		Create  bool   `json:"create"` // true: fail if the file exists
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	stream, err := c.WriteFile(r.Context())
	if err != nil {
		agentErr(w, err)
		return
	}
	_ = stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{
		Path: req.Path, Overwrite: !req.Create,
	}}})
	if req.Content != "" {
		_ = stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: []byte(req.Content)}})
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "write", "path", req.Path, "bytes", len(req.Content))
	writeJSON(w, http.StatusOK, toFileView(resp.GetInfo()))
}

func (a *API) downloadFile(w http.ResponseWriter, r *http.Request) {
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	p := r.URL.Query().Get("path")
	stream, err := c.ReadFile(r.Context(), &agentv1.ReadFileRequest{Path: p})
	if err != nil {
		agentErr(w, err)
		return
	}
	first, err := stream.Recv()
	if err != nil && err != io.EOF {
		agentErr(w, err)
		return
	}
	name := path.Base(p)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	if first != nil && first.GetInfo() != nil {
		w.Header().Set("Content-Length", strconv.FormatInt(first.GetInfo().GetSize(), 10))
	}
	a.auditFile(r, "download", "path", p)
	if first != nil {
		if _, err := w.Write(first.GetData()); err != nil {
			return
		}
	}
	for {
		m, err := stream.Recv()
		if err != nil {
			return // EOF, or the agent failed mid-stream (client sees a truncated download)
		}
		if _, err := w.Write(m.GetData()); err != nil {
			return
		}
	}
}

// uploadFile streams the raw request body to path. It requires the
// X-OpsHub-Upload header: custom headers can't be sent cross-site without a
// CORS preflight, which protects this non-JSON endpoint from CSRF.
func (a *API) uploadFile(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-OpsHub-Upload") != "1" {
		writeErr(w, http.StatusBadRequest, "missing X-OpsHub-Upload header")
		return
	}
	maxBytes := a.maxUploadBytes()
	if r.ContentLength > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("上传文件超过大小限制（最大 %d 字节）", maxBytes))
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	p := r.URL.Query().Get("path")
	uploadCtx, cancelUpload := context.WithCancel(r.Context())
	defer cancelUpload()
	stream, err := c.WriteFile(uploadCtx)
	if err != nil {
		agentErr(w, err)
		return
	}
	if err := stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Header{Header: &agentv1.WriteFileHeader{
		Path: p, Overwrite: r.URL.Query().Get("overwrite") == "1",
	}}}); err != nil {
		agentErr(w, err)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxBytes)
	buf := make([]byte, 256*1024)
	var total int64
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBytes {
				cancelUpload()
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("上传文件超过大小限制（最大 %d 字节）", maxBytes))
				return
			}
			if err := stream.Send(&agentv1.WriteFileRequest{Payload: &agentv1.WriteFileRequest_Data{Data: buf[:n]}}); err != nil {
				break // the agent rejected the write; CloseAndRecv reports why
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			cancelUpload()
			var maxErr *http.MaxBytesError
			if errors.As(rerr, &maxErr) {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("上传文件超过大小限制（最大 %d 字节）", maxBytes))
				return
			}
			writeErr(w, http.StatusBadRequest, "上传中断")
			return
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "upload", "path", p, "bytes", total)
	writeJSON(w, http.StatusOK, toFileView(resp.GetInfo()))
}

func (a *API) makeDir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	if _, err := c.MakeDir(r.Context(), &agentv1.MakeDirRequest{Path: req.Path}); err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "mkdir", "path", req.Path)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) renameFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From string `json:"from"`
		To   string `json:"to"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	if _, err := c.Rename(r.Context(), &agentv1.RenameRequest{From: req.From, To: req.To}); err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "rename", "from", req.From, "to", req.To)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) deleteFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths []string `json:"paths"`
	}
	if err := readJSON(r, &req); err != nil || len(req.Paths) == 0 {
		writeErr(w, http.StatusBadRequest, "paths required")
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	if _, err := c.Remove(r.Context(), &agentv1.RemoveRequest{Paths: req.Paths}); err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "delete", "paths", req.Paths)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *API) chmodFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Mode      string `json:"mode"`
		Recursive bool   `json:"recursive"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	mode, err := strconv.ParseUint(req.Mode, 8, 32)
	if err != nil || mode > 0o7777 {
		writeErr(w, http.StatusBadRequest, "权限格式不正确，应为 3-4 位八进制数字，如 755")
		return
	}
	c, ok := a.control(w, r)
	if !ok {
		return
	}
	if _, err := c.Chmod(r.Context(), &agentv1.ChmodRequest{Path: req.Path, Mode: uint32(mode), Recursive: req.Recursive}); err != nil {
		agentErr(w, err)
		return
	}
	a.auditFile(r, "chmod", "path", req.Path, "mode", req.Mode, "recursive", req.Recursive)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
