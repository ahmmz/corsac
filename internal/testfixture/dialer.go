// Package testfixture provides reusable in-memory SSH fixtures for tests.
package testfixture

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type PipeDialer struct {
	Serve     func(net.Conn)
	DialError error
	Closed    atomic.Bool
	Buffered  bool
}

func (dialer *PipeDialer) DialTimeout(string, string, time.Duration) (net.Conn, error) {
	if dialer.DialError != nil {
		return nil, dialer.DialError
	}
	client, server := net.Pipe()
	if dialer.Buffered {
		client = newBufferedTestConn(client)
		server = newBufferedTestConn(server)
	}
	go func() {
		defer func() {
			dialer.Closed.Store(true)
			_ = server.Close()
		}()
		dialer.Serve(server)
	}()
	return client, nil
}

type bufferedTestConn struct {
	net.Conn
	writes chan []byte
	done   chan struct{}
	once   sync.Once
}

func newBufferedTestConn(conn net.Conn) net.Conn {
	buffered := &bufferedTestConn{
		Conn:   conn,
		writes: make(chan []byte, 32),
		done:   make(chan struct{}),
	}
	go func() {
		for {
			select {
			case data := <-buffered.writes:
				if _, err := buffered.Conn.Write(data); err != nil {
					return
				}
			case <-buffered.done:
				return
			}
		}
	}()
	return buffered
}

func (conn *bufferedTestConn) Write(data []byte) (int, error) {
	copyOfData := append([]byte(nil), data...)
	select {
	case <-conn.done:
		return 0, net.ErrClosed
	case conn.writes <- copyOfData:
		return len(data), nil
	}
}

func (conn *bufferedTestConn) Close() error {
	conn.once.Do(func() {
		close(conn.done)
	})
	return conn.Conn.Close()
}

func (*PipeDialer) Exec(context.Context, string) ([]byte, error) {
	return nil, errors.New("not implemented")
}
