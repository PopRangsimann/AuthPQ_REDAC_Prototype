// Package transport is request/response messaging between processes over TCP (plan §1,
// "Messaging"). Each frame is a 4-byte big-endian length followed by a CBOR-encoded envelope;
// one connection carries many concurrent calls, matched by id. Byte counts are kept per
// method at both ends, so message sizes are measured, not estimated.
package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/fxamacker/cbor/v2"
)

// frameHeader is the size of the length prefix. Source: the frame format above (uint32).
const frameHeader = 4

// envelope is one frame's content.
type envelope struct {
	ID     uint64 `cbor:"1,keyasint"`
	Method string `cbor:"2,keyasint,omitempty"`
	Body   []byte `cbor:"3,keyasint,omitempty"`
	Err    string `cbor:"4,keyasint,omitempty"` // remote error text
	Code   string `cbor:"5,keyasint,omitempty"` // name of a registered sentinel error
}

var (
	enc cbor.EncMode
	dec cbor.DecMode
)

func init() {
	var err error
	// Core deterministic encoding; byte arrays (digests) as byte strings, not integer arrays.
	eo := cbor.CoreDetEncOptions()
	eo.ByteArray = cbor.ByteArrayToByteSlice
	if enc, err = eo.EncMode(); err != nil {
		panic(err)
	}
	if dec, err = (cbor.DecOptions{}).DecMode(); err != nil {
		panic(err)
	}
}

// Marshal and Unmarshal are the message encoding.
func Marshal(v any) ([]byte, error)   { return enc.Marshal(v) }
func Unmarshal(b []byte, v any) error { return dec.Unmarshal(b, v) }
func frameSize(payload int) int       { return frameHeader + payload }
func errTooLarge(n, limit uint32) error {
	return fmt.Errorf("transport: frame of %d bytes exceeds the limit %d", n, limit)
}

// ErrClosed is returned for calls on a closed connection.
var ErrClosed = errors.New("transport: connection closed")

// ---------------------------------------------------------------- errors

// Sentinel errors cross the wire by name, so callers can still test them with errors.Is.
var (
	regMu    sync.RWMutex
	registry = map[string]error{}
)

// RegisterErrors makes sentinel errors survive a remote call. Each is known by its text.
func RegisterErrors(errs ...error) {
	regMu.Lock()
	defer regMu.Unlock()
	for _, e := range errs {
		if old, ok := registry[e.Error()]; ok && old != e {
			panic("transport: two registered errors share the text " + e.Error())
		}
		registry[e.Error()] = e
	}
}

// codeOf is the code of the first registered sentinel in err's tree, visited in the order
// errors.Is visits it (err, then what it wraps, depth first). When err wraps several
// sentinels the outermost one is chosen, the same one on every call.
func codeOf(err error) string {
	regMu.RLock()
	defer regMu.RUnlock()
	return firstCode(err)
}

func firstCode(err error) string {
	if err == nil {
		return ""
	}
	if e, ok := registry[err.Error()]; ok && e == err {
		return err.Error()
	}
	switch u := err.(type) {
	case interface{ Unwrap() error }:
		return firstCode(u.Unwrap())
	case interface{ Unwrap() []error }:
		for _, w := range u.Unwrap() {
			if c := firstCode(w); c != "" {
				return c
			}
		}
	}
	return ""
}

// RemoteError is an error returned by the other side.
type RemoteError struct {
	Method, Msg string
	sentinel    error
}

func (e *RemoteError) Error() string { return fmt.Sprintf("remote %s: %s", e.Method, e.Msg) }
func (e *RemoteError) Unwrap() error { return e.sentinel }

// ErrorCode is the registered name of the sentinel err wraps ("" if none), for errors carried
// inside message bodies.
func ErrorCode(err error) string { return codeOf(err) }

// RebuildError turns a carried (code, message) back into an error that matches its sentinel.
func RebuildError(method, code, msg string) error {
	return remoteError(method, envelope{Err: msg, Code: code})
}

func remoteError(method string, env envelope) error {
	regMu.RLock()
	s := registry[env.Code]
	regMu.RUnlock()
	return &RemoteError{Method: method, Msg: env.Err, sentinel: s}
}

// ---------------------------------------------------------------- framing and statistics

// Stats counts calls and bytes (frames, header included) per method.
type Stats struct {
	Calls     uint64
	BytesSent uint64
	BytesRecv uint64
}

type counter struct {
	mu sync.Mutex
	m  map[string]Stats
}

func (c *counter) add(method string, calls uint64, sent, recv int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]Stats{}
	}
	s := c.m[method]
	s.Calls += calls
	s.BytesSent += uint64(sent)
	s.BytesRecv += uint64(recv)
	c.m[method] = s
}

func (c *counter) snapshot() map[string]Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Stats, len(c.m))
	for k, v := range c.m {
		out[k] = v
	}
	return out
}

func writeFrame(w io.Writer, env envelope) (int, error) {
	b, err := enc.Marshal(env)
	if err != nil {
		return 0, err
	}
	buf := binary.BigEndian.AppendUint32(make([]byte, 0, frameSize(len(b))), uint32(len(b)))
	_, err = w.Write(append(buf, b...))
	return frameSize(len(b)), err
}

func readFrame(r io.Reader, limit uint32) (envelope, int, error) {
	var h [frameHeader]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return envelope{}, 0, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > limit {
		return envelope{}, 0, errTooLarge(n, limit)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return envelope{}, 0, err
	}
	var env envelope
	if err := dec.Unmarshal(b, &env); err != nil {
		return envelope{}, 0, err
	}
	return env, frameSize(int(n)), nil
}

// ---------------------------------------------------------------- server

// Handler serves one method: it receives the request body and returns the response body.
type Handler func(ctx context.Context, body []byte) ([]byte, error)

// Server accepts connections and dispatches calls to handlers, each call in its own goroutine.
type Server struct {
	MaxFrame uint32 // largest accepted frame (from the deployment configuration)

	mu       sync.Mutex
	handlers map[string]Handler
	ln       net.Listener
	conns    map[net.Conn]bool
	wg       sync.WaitGroup
	stats    counter
}

// NewServer returns a server accepting frames up to maxFrame bytes.
func NewServer(maxFrame uint32) *Server {
	return &Server{MaxFrame: maxFrame, handlers: map[string]Handler{}, conns: map[net.Conn]bool{}}
}

// Handle registers a raw handler.
func (s *Server) Handle(method string, h Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handlers[method] = h
}

// Handle registers a typed handler: the request and response are CBOR-encoded values.
func Handle[Req, Resp any](s *Server, method string, f func(context.Context, Req) (Resp, error)) {
	s.Handle(method, func(ctx context.Context, body []byte) ([]byte, error) {
		var req Req
		if err := dec.Unmarshal(body, &req); err != nil {
			return nil, fmt.Errorf("transport: decoding %s request: %w", method, err)
		}
		resp, err := f(ctx, req)
		if err != nil {
			return nil, err
		}
		return enc.Marshal(resp)
	})
}

// Stats returns per-method counts as seen by the server (Sent = responses).
func (s *Server) Stats() map[string]Stats { return s.stats.snapshot() }

// Listen starts serving on addr ("host:port"; port 0 picks a free port) and returns the
// address actually used.
func (s *Server) Listen(addr string) (string, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns[c] = true
			s.mu.Unlock()
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.serve(c) }()
		}
	}()
	return ln.Addr().String(), nil
}

func (s *Server) serve(c net.Conn) {
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	var wmu sync.Mutex
	var calls sync.WaitGroup
	defer calls.Wait()
	for {
		env, n, err := readFrame(c, s.MaxFrame)
		if err != nil {
			return
		}
		s.mu.Lock()
		h, ok := s.handlers[env.Method]
		s.mu.Unlock()
		calls.Add(1)
		go func() {
			defer calls.Done()
			out := envelope{ID: env.ID}
			if !ok {
				out.Err = "unknown method " + env.Method
			} else if body, err := h(ctx, env.Body); err != nil {
				out.Err, out.Code = err.Error(), codeOf(err)
			} else {
				out.Body = body
			}
			wmu.Lock()
			sent, _ := writeFrame(c, out)
			wmu.Unlock()
			s.stats.add(env.Method, 1, sent, n)
		}()
	}
}

// Close stops accepting, closes every connection and waits for running calls.
func (s *Server) Close() {
	s.mu.Lock()
	if s.ln != nil {
		s.ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// ---------------------------------------------------------------- client

// Client calls one server over one connection, opened on first use and reopened after a
// failure.
type Client struct {
	Addr     string
	MaxFrame uint32

	mu      sync.Mutex
	conn    net.Conn
	wmu     sync.Mutex
	nextID  uint64
	pending map[uint64]chan reply
	stats   counter
}

// reply is a response frame and its size on the wire.
type reply struct {
	env  envelope
	size int
}

// NewClient returns a client for addr accepting frames up to maxFrame bytes.
func NewClient(addr string, maxFrame uint32) *Client { return &Client{Addr: addr, MaxFrame: maxFrame} }

// Stats returns per-method counts as seen by the client (Sent = requests).
func (c *Client) Stats() map[string]Stats { return c.stats.snapshot() }

func (c *Client) connect(ctx context.Context) (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		return c.conn, nil
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return nil, err
	}
	c.conn, c.pending = conn, map[uint64]chan reply{}
	go c.read(conn)
	return conn, nil
}

func (c *Client) read(conn net.Conn) {
	for {
		env, n, err := readFrame(conn, c.MaxFrame)
		c.mu.Lock()
		if err != nil {
			if c.conn == conn { // fail every pending call; the next call reconnects
				for _, ch := range c.pending {
					close(ch)
				}
				c.conn, c.pending = nil, nil
			}
			c.mu.Unlock()
			conn.Close()
			return
		}
		ch := c.pending[env.ID]
		delete(c.pending, env.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- reply{env, n}
		}
	}
}

// CallRaw sends a request body and returns the response body.
func (c *Client) CallRaw(ctx context.Context, method string, body []byte) ([]byte, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	ch := make(chan reply, 1)
	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()

	c.wmu.Lock()
	sent, err := writeFrame(conn, envelope{ID: id, Method: method, Body: body})
	c.wmu.Unlock()
	if err != nil {
		conn.Close()
		return nil, err
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.pending != nil {
			delete(c.pending, id)
		}
		c.mu.Unlock()
		return nil, ctx.Err()
	case r, ok := <-ch:
		if !ok {
			return nil, ErrClosed
		}
		c.stats.add(method, 1, sent, r.size)
		if r.env.Err != "" {
			return nil, remoteError(method, r.env)
		}
		return r.env.Body, nil
	}
}

// Call sends req and decodes the response into resp (which may be nil).
func (c *Client) Call(ctx context.Context, method string, req, resp any) error {
	body, err := enc.Marshal(req)
	if err != nil {
		return err
	}
	out, err := c.CallRaw(ctx, method, body)
	if err != nil {
		return err
	}
	if resp == nil {
		return nil
	}
	return dec.Unmarshal(out, resp)
}

// Close closes the connection; pending calls fail.
func (c *Client) Close() {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}
