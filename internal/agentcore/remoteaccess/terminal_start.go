package remoteaccess

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/creack/pty"
	"github.com/labtether/labtether-agent/internal/agentcore/streaminput"
	"github.com/labtether/labtether-agent/internal/securityruntime"
	"github.com/labtether/protocol"
	"io"
	"log"
	"os"
	"os/exec"
	"time"
)

type pendingTerminalStart struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// HandleTerminalStart remains synchronous for direct callers.
func (tm *TerminalManager) HandleTerminalStart(transport MessageSender, msg protocol.Message) {
	if start := tm.PrepareTerminalStart(transport, msg); start != nil {
		start()
	}
}

// PrepareTerminalStart reserves in socket receipt order; the returned work may
// run asynchronously. Close/CloseAll cancels this exact start before promotion.
func (tm *TerminalManager) PrepareTerminalStart(transport MessageSender, msg protocol.Message) func() {
	var req protocol.TerminalStartData
	if err := json.Unmarshal(msg.Data, &req); err != nil {
		log.Printf("terminal: invalid start request: %v", err)
		return nil
	}

	if req.SessionID == "" {
		log.Printf("terminal: start request missing session_id")
		return nil
	}

	tm.Mu.Lock()
	if _, exists := tm.Sessions[req.SessionID]; exists || tm.pending[req.SessionID] != nil {
		tm.Mu.Unlock()
		return nil
	}
	if len(tm.Sessions)+len(tm.pending) >= MaxTerminalSessions {
		tm.Mu.Unlock()
		return func() { SendTerminalClosed(transport, req.SessionID, "max terminal sessions reached") }
	}
	if tm.pending == nil {
		tm.pending = make(map[string]*pendingTerminalStart)
	}
	startCtx := context.Background()
	if owner, ok := transport.(interface{ Context() context.Context }); ok {
		startCtx = owner.Context()
	}
	ctx, cancel := context.WithCancel(startCtx)
	pending := &pendingTerminalStart{ctx: ctx, cancel: cancel}
	tm.pending[req.SessionID] = pending
	tm.Mu.Unlock()
	return func() { tm.startTerminal(transport, req, pending) }
}

func (tm *TerminalManager) startTerminal(transport MessageSender, req protocol.TerminalStartData, pending *pendingTerminalStart) {
	defer func() {
		tm.Mu.Lock()
		if tm.pending[req.SessionID] == pending {
			delete(tm.pending, req.SessionID)
			pending.cancel()
		}
		tm.Mu.Unlock()
	}()
	if pending.ctx.Err() != nil {
		return
	}

	cols := req.Cols
	rows := req.Rows
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 40
	}

	// Determine command to run: tmux session or plain shell.
	startDir := tm.startDir
	if startDir == "" {
		startDir = terminalStartDir()
	}
	tmuxAttached := false
	attachedTmuxPath := ""
	var cmd *exec.Cmd
	var native *nativeTerminal
	var err error
	if req.UseTmux && req.TmuxSession != "" {
		tmuxPath, lookErr := exec.LookPath("tmux")
		if lookErr == nil && tmuxPath != "" {
			attachedTmuxPath = tmuxPath
			// A control-mode client relays the shell's own output, which gives
			// the browser real scroll-back. Older tmux, or a start that fails,
			// attaches through a PTY as before.
			native, cmd = tm.startTmuxControl(pending.ctx, tmuxPath, req, startDir, ClampUint16(cols), ClampUint16(rows))
			if native == nil {
				cmd, err = securityruntime.NewCommandContext(pending.ctx, tmuxPath, tmuxStartArgs(req.TmuxSession, startDir)...)
				if err != nil {
					log.Printf("terminal: tmux command blocked by runtime policy for session %s: %v", req.SessionID, err)
					tm.sendPendingTerminalFailure(transport, req.SessionID, pending, "failed to start tmux: "+err.Error())
					return
				}
			}
			tmuxAttached = true
		} else {
			log.Printf("terminal: tmux requested but not found for session %s, falling back to plain shell", req.SessionID)
			cmd, err = newTerminalShellCommand(pending.ctx, req.Shell)
			if err != nil {
				log.Printf("terminal: shell command blocked by runtime policy for session %s: %v", req.SessionID, err)
				tm.sendPendingTerminalFailure(transport, req.SessionID, pending, "failed to start shell: "+err.Error())
				return
			}
		}
	} else {
		cmd, err = newTerminalShellCommand(pending.ctx, req.Shell)
		if err != nil {
			log.Printf("terminal: shell command blocked by runtime policy for session %s: %v", req.SessionID, err)
			tm.sendPendingTerminalFailure(transport, req.SessionID, pending, "failed to start shell: "+err.Error())
			return
		}
	}
	var ptmx *os.File
	if native == nil {
		cmd.Env = append(append(securityruntime.SanitizedChildEnv(), "TERM=xterm-256color"), tm.tmuxEnv...)
		if startDir != "" {
			cmd.Dir = startDir
		}

		startPTY := tm.startPTY
		if startPTY == nil {
			startPTY = pty.StartWithSize
		}
		ptmx, err = startPTY(cmd, &pty.Winsize{
			Cols: ClampUint16(cols),
			Rows: ClampUint16(rows),
		})
		if errors.Is(err, pty.ErrUnsupported) {
			// creack/pty has no Windows backend. Windows gets a pseudo console
			// (ConPTY), or a stdin/stdout pipe bridge where the system has none.
			// Either way the shell passes the same allowlist and agent channel.
			native, err = startNativeTerminal(pending.ctx, cmd, ClampUint16(cols), ClampUint16(rows))
		}
		if err != nil {
			log.Printf("terminal: failed to start PTY for session %s: %v", req.SessionID, err)
			tm.sendPendingTerminalFailure(transport, req.SessionID, pending, "failed to start shell: "+err.Error())
			return
		}
	}

	sess := &TerminalSession{
		sessionID:  req.SessionID,
		cancel:     pending.cancel,
		Ptmx:       ptmx,
		cmd:        cmd,
		done:       make(chan struct{}),
		outputDone: make(chan struct{}),
	}

	var inputStream io.WriteCloser = ptmx
	var nativeDone <-chan error
	drainTimeout := terminalOutputDrainTimeout
	if native != nil {
		drainTimeout = max(drainTimeout, native.drainTimeout)
		sess.input, sess.output = native.input, native.output
		sess.resize, sess.stop, sess.outputChunk = native.resize, native.stop, native.outputChunk
		inputStream, nativeDone = native.input, native.done
	}
	sess.inputWriter = streaminput.New(inputStream, func(error) { sess.terminate() })

	tm.Mu.Lock()
	if tm.pending[req.SessionID] != pending || pending.ctx.Err() != nil {
		tm.Mu.Unlock()
		sess.terminate()
		pending.cancel()
		if nativeDone != nil {
			<-nativeDone
		} else {
			_ = cmd.Wait()
		}
		return
	}
	delete(tm.pending, req.SessionID)
	tm.Sessions[req.SessionID] = sess
	tm.Mu.Unlock()

	// Notify hub that terminal is ready
	sendTerminalStartedWithTmux(transport, req.SessionID, tmuxAttached)

	// Stream PTY output → hub. The streamOutput goroutine is responsible
	// for final teardown once its Read loop exits naturally (on EOF/EIO
	// after the child closes its slave PTY). Closing Ptmx elsewhere while
	// streamOutput is still reading causes "file already closed" errors
	// and loses any buffered output, which breaks large-output tests.
	go func() {
		defer close(sess.outputDone)
		tm.streamOutput(transport, sess)
		if tm.cleanupSession(sess) {
			reason := terminalShellExitedReason
			if attachedTmuxPath != "" {
				reason = tm.tmuxClientCloseReason(attachedTmuxPath, req.TmuxSession)
			}
			SendTerminalClosed(transport, req.SessionID, sess.inputWriter.Reason(reason))
		}
	}()

	// Wait for process exit, preserving normal final output before bounding
	// a descendant that keeps the terminal open after its shell has exited.
	go func() {
		if nativeDone != nil {
			<-nativeDone
		} else {
			_ = cmd.Wait()
		}
		close(sess.done)
		select {
		case <-sess.outputDone:
		case <-time.After(drainTimeout):
			// Give normal output time to drain, then release the orphaned stream.
			sess.close()
		}
	}()
}

func (tm *TerminalManager) sendPendingTerminalFailure(transport MessageSender, id string, pending *pendingTerminalStart, reason string) {
	tm.Mu.Lock()
	current := tm.pending[id] == pending && pending.ctx.Err() == nil
	tm.Mu.Unlock()
	if current {
		SendTerminalClosed(transport, id, reason)
	}
}

// newTerminalShellCommand returns the shell for a terminal. A shell named in
// the Hub's request is input: as a path it must be the program PATH finds for
// its name. Without one, DetectShell picks it from the agent's own SHELL
// variable and fixed locations, which may lie outside PATH.
func newTerminalShellCommand(ctx context.Context, requested string) (*exec.Cmd, error) {
	if requested != "" {
		return securityruntime.NewCommandContext(ctx, requested)
	}
	return securityruntime.NewAgentPathCommandContext(ctx, DetectShell())
}
