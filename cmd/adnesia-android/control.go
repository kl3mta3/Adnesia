//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// The control protocol is newline-delimited JSON over a Unix stream socket
// that the Android app connects to. Messages from the app:
//
//	{"op":"hello","package":"<app id>","dns":["1.2.3.4",...],"ca_trusted":false}
//	{"op":"tun","dns":[...]}        the VPN tunnel's file descriptor rides along as SCM_RIGHTS
//	{"op":"stop"}                   the VPN was stopped; drop the tunnel
//	{"op":"dns","dns":[...]}        the underlying network's resolvers changed
//	{"op":"ca","trusted":true}      the app probed whether the user CA is installed
//	{"op":"owner","id":7,"package":"com.android.chrome"}   answer to a lookup
//
// Messages to the app:
//
//	{"op":"ready"}                  lists loaded, proxy and dashboard listening
//	{"op":"owner","id":7,"port":"54321"}   which app owns the client connection from 127.0.0.1:54321?
//
// When the app's connection drops the tunnel is closed, so a dead app never
// leaves a half-working VPN behind.
type controlServer struct {
	core *core
	log  *slog.Logger

	ln net.Listener

	mu      sync.Mutex
	conn    *net.UnixConn
	w       *bufio.Writer
	pending map[int64]chan string
	nextID  atomic.Int64
	isReady atomic.Bool

	tunMu     sync.Mutex
	tunCancel context.CancelFunc
	pendingFD int // a tunnel handed over before the core was ready; -1 when none
}

type message struct {
	Op           string   `json:"op"`
	Package      string   `json:"package,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	Trusted      *bool    `json:"ca_trusted,omitempty"`
	TrustedShort *bool    `json:"trusted,omitempty"`
	ID           int64    `json:"id,omitempty"`
	Port         string   `json:"port,omitempty"`
}

func newControlServer(c *core, log *slog.Logger) *controlServer {
	return &controlServer{core: c, log: log, pending: make(map[int64]chan string), pendingFD: -1}
}

func (s *controlServer) listen(path string) error {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	_ = os.Chmod(path, 0o600)
	s.ln = ln
	go s.accept()
	s.log.Info("control socket listening", "path", path)
	return nil
}

func (s *controlServer) close() {
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.dropTun()
}

// ready tells a connected app that the core is serving; a later connection
// is told on arrival.
func (s *controlServer) ready() {
	s.isReady.Store(true)
	s.tunMu.Lock()
	fd := s.pendingFD
	s.pendingFD = -1
	s.tunMu.Unlock()
	if fd >= 0 {
		s.startTun(fd)
	}
	s.send(message{Op: "ready"})
}

func (s *controlServer) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		old := s.conn
		s.conn, s.w = uc, bufio.NewWriter(uc)
		s.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		if s.isReady.Load() {
			s.send(message{Op: "ready"})
		}
		go s.serve(uc)
	}
}

// serve reads the app's messages, collecting any file descriptors that arrive
// with them, until the connection ends.
func (s *controlServer) serve(uc *net.UnixConn) {
	defer func() {
		s.mu.Lock()
		if s.conn == uc {
			s.conn, s.w = nil, nil
		}
		s.mu.Unlock()
		_ = uc.Close()
		s.dropTun()
		s.log.Info("app disconnected from control socket")
	}()
	buf := make([]byte, 64<<10)
	oob := make([]byte, 512)
	var acc bytes.Buffer
	var fds []int
	for {
		n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
		if err != nil {
			return
		}
		if oobn > 0 {
			if msgs, err := syscall.ParseSocketControlMessage(oob[:oobn]); err == nil {
				for _, m := range msgs {
					if got, err := syscall.ParseUnixRights(&m); err == nil {
						fds = append(fds, got...)
					}
				}
			}
		}
		acc.Write(buf[:n])
		for {
			line, err := acc.ReadBytes('\n')
			if err != nil {
				acc.Write(line) // incomplete; keep for the next read
				break
			}
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var m message
			if err := json.Unmarshal(line, &m); err != nil {
				s.log.Warn("control: bad message", "err", err)
				continue
			}
			s.handle(m, &fds)
		}
	}
}

func (s *controlServer) handle(m message, fds *[]int) {
	c := s.core
	switch m.Op {
	case "hello":
		if m.Package != "" {
			pkg := m.Package
			c.ownPkg.Store(&pkg)
		}
		if len(m.DNS) > 0 {
			c.setUpstreams(m.DNS)
		}
		if m.Trusted != nil {
			c.caTrusted.Store(*m.Trusted)
		}
		s.log.Info("app connected", "package", m.Package, "ca_trusted", m.Trusted != nil && *m.Trusted)
	case "tun":
		if len(m.DNS) > 0 {
			c.setUpstreams(m.DNS)
		}
		if len(*fds) == 0 {
			s.log.Warn("control: tun message without a file descriptor")
			return
		}
		fd := (*fds)[0]
		for _, extra := range (*fds)[1:] {
			_ = syscall.Close(extra)
		}
		*fds = nil
		s.startTun(fd)
	case "stop":
		s.dropTun()
	case "dns":
		c.setUpstreams(m.DNS)
	case "ca":
		if m.TrustedShort != nil {
			c.caTrusted.Store(*m.TrustedShort)
			s.log.Info("certificate status", "trusted", *m.TrustedShort)
		}
	case "owner":
		s.mu.Lock()
		ch := s.pending[m.ID]
		delete(s.pending, m.ID)
		s.mu.Unlock()
		if ch != nil {
			ch <- m.Package
		}
	default:
		s.log.Warn("control: unknown op", "op", m.Op)
	}
}

func (s *controlServer) startTun(fd int) {
	s.dropTun()
	if !s.isReady.Load() || s.core.dns == nil {
		s.tunMu.Lock()
		if s.pendingFD >= 0 {
			_ = syscall.Close(s.pendingFD)
		}
		s.pendingFD = fd
		s.tunMu.Unlock()
		s.log.Info("tunnel received before the core was ready; holding it")
		return
	}
	f := os.NewFile(uintptr(fd), "tun")
	if f == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.tunMu.Lock()
	s.tunCancel = func() {
		cancel()
		_ = f.Close()
	}
	s.tunMu.Unlock()
	s.log.Info("tunnel attached; DNS filtering on")
	go func() {
		if err := s.core.dns.Serve(ctx, f); err != nil {
			s.log.Warn("tunnel read loop ended", "err", err)
		}
	}()
}

func (s *controlServer) dropTun() {
	s.tunMu.Lock()
	cancel := s.tunCancel
	s.tunCancel = nil
	if s.pendingFD >= 0 {
		_ = syscall.Close(s.pendingFD)
		s.pendingFD = -1
	}
	s.tunMu.Unlock()
	if cancel != nil {
		cancel()
		s.log.Info("tunnel detached; DNS filtering off")
	}
}

func (s *controlServer) send(m message) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.w == nil {
		return
	}
	b, _ := json.Marshal(m)
	_, _ = s.w.Write(append(b, '\n'))
	_ = s.w.Flush()
}

// ownerOf asks the app which package owns the client connection from
// 127.0.0.1:port. It fails quickly when no app is connected.
func (s *controlServer) ownerOf(port string) (string, error) {
	s.mu.Lock()
	if s.w == nil {
		s.mu.Unlock()
		return "", errors.New("app not connected")
	}
	id := s.nextID.Add(1)
	ch := make(chan string, 1)
	s.pending[id] = ch
	b, _ := json.Marshal(message{Op: "owner", ID: id, Port: port})
	_, _ = s.w.Write(append(b, '\n'))
	err := s.w.Flush()
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	select {
	case pkg := <-ch:
		return pkg, nil
	case <-time.After(1500 * time.Millisecond):
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return "", errors.New("owner lookup timed out")
	}
}
