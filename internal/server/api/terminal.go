package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/grpc/status"

	agentv1 "opshub/gen/opshub/agent/v1"
	auditdomain "opshub/internal/modules/audit/domain"
	"opshub/internal/platform/extension"
	"opshub/internal/platform/httpkit"
	"opshub/internal/server/store"
)

// terminal bridges a browser WebSocket to an agent PTY via AgentRouter.
//
// Browser -> server: binary frames = keystrokes; text frames = JSON control
// messages: {"type":"resize","cols":N,"rows":N}.
// Server -> browser: binary frames = terminal output; text frames = JSON
// {"type":"exit","code":N}, {"type":"error","message":"..."}, or
// {"type":"command_blocked","reason":"...","rule":"..."}.
//
// Lifecycle ordering (enforced to prevent pre-auth PTY spawning and races):
//  1. DialControl & websocket.Accept
//  2. Mandatory Audit Start (completes with 101/403/500 on exit, never pending)
//  3. TerminalInterceptor.OnOpen / TerminalRecorder.StartSession / CommandInterceptor
//  4. ONLY if policy allows: ctrl.Terminal(ctx) + TerminalStart
//  5. On exit: cancel ctx -> wait for agent->browser reader WaitGroup -> close hooks & audit.
func (a *API) terminal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctrl, err := a.agentRouter().DialControl(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	// Accept verifies Origin matches Host, which (with the SameSite session
	// cookie) prevents cross-site WebSocket hijacking.
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 20)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var wsWriteMu sync.Mutex
	writeWS := func(typ websocket.MessageType, b []byte) error {
		wsWriteMu.Lock()
		defer wsWriteMu.Unlock()
		return ws.Write(ctx, typ, b)
	}
	sendJSON := func(v any) {
		b, _ := json.Marshal(v)
		_ = writeWS(websocket.MessageText, b)
	}

	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	container := r.URL.Query().Get("container")

	u := userFrom(r.Context())
	username := ""
	orgID := "default"
	var userID int64
	if u != nil {
		username = u.Username
		userID = u.ID
		if u.OrgID != "" {
			orgID = u.OrgID
		}
	}
	ip := a.requestClientIP(r)

	sessionID := "term_" + store.RandomToken(12)
	meta := extension.TerminalSessionMeta{
		SessionID: sessionID,
		OrgID:     orgID,
		ServerID:  id,
		Container: container,
		UserID:    userID,
		Username:  username,
		ClientIP:  ip,
		Cols:      uint32(cols),
		Rows:      uint32(rows),
	}

	// Step 2: Mandatory terminal session audit (GET WebSocket bypasses auditMutation).
	var (
		auditEntryStr string
		termAuditSink auditdomain.AuditSink
		auditStatus   atomic.Int32
	)
	auditStatus.Store(http.StatusSwitchingProtocols)
	if a.audit != nil && u != nil {
		var base auditdomain.AuditSink = mutationAuditAdapter{sink: a.audit, user: u}
		if ext := a.extensions(); ext != nil {
			base = ext.DecorateAuditSink(base)
		}
		termAuditSink = base
		auditCtx := store.WithAuditMeta(r.Context(), store.AuditMeta{
			OrgID:     orgID,
			Module:    "terminal",
			ClientIP:  ip,
			RequestID: httpkit.RequestIDFromContext(r.Context()),
		})
		if aid, aerr := termAuditSink.Start(auditCtx, auditdomain.AuditEvent{
			OrgID:     orgID,
			ActorID:   strconv.FormatInt(userID, 10),
			Username:  username,
			Module:    "terminal",
			Action:    "GET /api/servers/{id}/terminal",
			Target:    id,
			ClientIP:  ip,
			RequestID: httpkit.RequestIDFromContext(r.Context()),
			Metadata:  map[string]any{"session_id": sessionID, "container": container},
			CreatedAt: time.Now().UTC(),
		}); aerr != nil {
			a.auditHealth.failed(true)
			a.log.Warn("terminal audit start failed", "server", id, "user", username, "err", aerr)
		} else {
			auditEntryStr = aid
			defer func() {
				cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer ccancel()
				stCode := int(auditStatus.Load())
				if stCode == 0 {
					stCode = http.StatusSwitchingProtocols
				}
				if cerr := termAuditSink.Complete(cctx, auditEntryStr, stCode, "response_recorded"); cerr != nil {
					a.auditHealth.failed(false)
					a.log.Warn("terminal audit completion failed", "audit_id", auditEntryStr, "status", stCode, "err", cerr)
				}
			}()
		}
	}

	var (
		closeReasonMu sync.Mutex
		closeReason   = "closed"
		exitCode      atomic.Int32
		hookMu        sync.Mutex
	)
	forceTerminate := func(reason string) {
		closeReasonMu.Lock()
		if reason != "" {
			closeReason = reason
		}
		closeReasonMu.Unlock()
		if reason == "" {
			reason = "session terminated by security policy"
		}
		banner := []byte("\r\n\x1b[1;31m[OpsHub Security] " + reason + "\x1b[0m\r\n")
		_ = writeWS(websocket.MessageBinary, banner)
		sendJSON(map[string]string{"type": "error", "message": reason})
		_ = ws.Close(websocket.StatusPolicyViolation, reason)
		cancel()
	}

	// Step 3: Policy authorization & recording hooks BEFORE opening remote PTY!
	var (
		tiHandle extension.TerminalSessionHandle
		recSink  extension.TerminalRecordingSink
		cmdInt   extension.CommandSessionInterceptor
	)
	if ext := a.extensions(); ext != nil {
		if ti := ext.TerminalInterceptor(); ti != nil {
			h, herr := ti.OnOpen(ctx, meta, forceTerminate)
			if herr != nil {
				auditStatus.Store(http.StatusForbidden)
				sendJSON(map[string]string{"type": "error", "message": herr.Error()})
				_ = ws.Close(websocket.StatusPolicyViolation, herr.Error())
				return
			}
			tiHandle = h
		}
		if rec := ext.TerminalRecorder(); rec != nil {
			s, rerr := rec.StartSession(ctx, meta)
			if rerr != nil {
				a.log.Warn("terminal recorder start failed", "server", id, "user", username, "err", rerr)
			} else if s != nil {
				recSink = s
			}
		}
		if ci := ext.CommandInterceptor(); ci != nil {
			cmdInt = ci.NewSession(ctx, meta)
		}
	}

	var (
		readerWG sync.WaitGroup
		tsStream agentv1.AgentControlService_TerminalClient
	)
	// Register a single ordered teardown defer so that on ANY exit path:
	// 1. cancel() & tsStream.CloseSend() stop the agent->browser reader goroutine,
	// 2. readerWG.Wait() guarantees zero concurrent OnOutput calls remain,
	// 3. ONLY THEN are OnClose / recSink.Close / cmdInt.Close invoked.
	defer func() {
		cancel()
		if tsStream != nil {
			_ = tsStream.CloseSend()
		}
		readerWG.Wait()
		hookMu.Lock()
		defer hookMu.Unlock()
		if tiHandle != nil {
			closeReasonMu.Lock()
			cr := closeReason
			closeReasonMu.Unlock()
			_ = tiHandle.OnClose(exitCode.Load(), cr)
		}
		if recSink != nil {
			if cerr := recSink.Close(exitCode.Load()); cerr != nil {
				a.log.Warn("terminal recorder close failed", "server", id, "err", cerr)
			}
		}
		if cmdInt != nil {
			_ = cmdInt.Close()
		}
	}()

	// Step 4: Policy allowed — now start the remote PTY on the target agent.
	ts, err := ctrl.Terminal(ctx)
	if err == nil {
		tsStream = ts
		err = ts.Send(&agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Start{
			Start: &agentv1.TerminalStart{Cols: uint32(cols), Rows: uint32(rows), Container: container},
		}})
	}
	if err != nil {
		auditStatus.Store(http.StatusInternalServerError)
		closeReasonMu.Lock()
		closeReason = "pty_start_failed"
		closeReasonMu.Unlock()
		sendJSON(map[string]string{"type": "error", "message": status.Convert(err).Message()})
		ws.Close(websocket.StatusInternalError, "")
		return
	}

	a.log.Info("terminal opened", "server", id, "container", container, "user", username, "ip", ip)
	defer a.log.Info("terminal closed", "server", id, "user", username)

	// agent -> browser
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		defer cancel()
		for {
			m, err := ts.Recv()
			if err != nil {
				if ctx.Err() == nil {
					sendJSON(map[string]string{"type": "error", "message": "连接中断：" + status.Convert(err).Message()})
				}
				return
			}
			switch p := m.GetPayload().(type) {
			case *agentv1.TerminalResponse_Output:
				now := time.Now().UTC()
				hookMu.Lock()
				if tiHandle != nil {
					tiHandle.OnOutput(now, p.Output)
				}
				if recSink != nil {
					recSink.OnOutput(now, p.Output)
				}
				hookMu.Unlock()
				if writeWS(websocket.MessageBinary, p.Output) != nil {
					return
				}
			case *agentv1.TerminalResponse_ExitCode:
				exitCode.Store(p.ExitCode)
				sendJSON(map[string]any{"type": "exit", "code": p.ExitCode})
				ws.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}()

	// browser -> agent
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		var req *agentv1.TerminalRequest
		if typ == websocket.MessageBinary {
			now := time.Now().UTC()
			var dec extension.CommandDecision
			hookMu.Lock()
			if tiHandle != nil {
				dec = tiHandle.OnInput(ctx, now, data)
			}
			if !dec.Blocked && cmdInt != nil {
				dec = cmdInt.InspectInput(ctx, data)
			}
			if dec.Blocked {
				reason := dec.Reason
				if reason == "" {
					reason = "high-risk command blocked by security policy"
				}
				banner := []byte("\r\n\x1b[1;31m[OpsHub Security] Command blocked: " + reason + "\x1b[0m\r\n")
				if tiHandle != nil {
					tiHandle.OnOutput(now, banner)
				}
				if recSink != nil {
					recSink.OnOutput(now, banner)
				}
				hookMu.Unlock()
				// Inject Ctrl+C to clear any buffered remote shell line before notifying browser.
				_ = ts.Send(&agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Input{Input: []byte{0x03}}})
				_ = writeWS(websocket.MessageBinary, banner)
				sendJSON(map[string]any{
					"type":        "command_blocked",
					"reason":      reason,
					"rule":        dec.MatchedRule,
					"action":      dec.Action,
					"proposal_id": dec.ProposalID,
				})
				continue
			}
			if recSink != nil {
				recSink.OnInput(now, data)
			}
			hookMu.Unlock()
			req = &agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Input{Input: data}}
		} else {
			var msg struct {
				Type string `json:"type"`
				Cols uint32 `json:"cols"`
				Rows uint32 `json:"rows"`
			}
			if json.Unmarshal(data, &msg) != nil || msg.Type != "resize" {
				continue
			}
			now := time.Now().UTC()
			hookMu.Lock()
			if tiHandle != nil {
				tiHandle.OnResize(now, msg.Cols, msg.Rows)
			}
			if recSink != nil {
				recSink.OnResize(now, msg.Cols, msg.Rows)
			}
			hookMu.Unlock()
			req = &agentv1.TerminalRequest{Payload: &agentv1.TerminalRequest_Resize{
				Resize: &agentv1.TerminalSize{Cols: msg.Cols, Rows: msg.Rows},
			}}
		}
		if ts.Send(req) != nil {
			return
		}
	}
}
