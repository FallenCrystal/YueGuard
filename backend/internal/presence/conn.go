package presence

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type outboundFrame struct {
	isClose     bool
	closeCode   int
	closeReason string
	payload     []byte
}

// deviceConn wraps a single Device WebSocket with strict single-writer serialization
// and deterministic custom close code delivery (4001-4005).
type deviceConn struct {
	connID          string
	deviceID        string
	groupID         string
	ws              *websocket.Conn
	sendCh          chan outboundFrame
	readDone        chan struct{}
	writeDone       chan struct{}
	stopCh          chan struct{}
	stopOnce        sync.Once
	closeOnce       sync.Once
	closingWithCode atomic.Bool
}

func newDeviceConn(deviceID, groupID string, ws *websocket.Conn) *deviceConn {
	return &deviceConn{
		deviceID:  deviceID,
		groupID:   groupID,
		ws:        ws,
		sendCh:    make(chan outboundFrame, 64),
		readDone:  make(chan struct{}),
		writeDone: make(chan struct{}),
		stopCh:    make(chan struct{}),
	}
}

func (c *deviceConn) startWritePump() {
	go func() {
		defer close(c.writeDone)
		defer c.closeSocket()
		for {
			select {
			case <-c.stopCh:
				return
			case frame := <-c.sendCh:
				if frame.isClose {
					_ = c.ws.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
					_ = c.ws.WriteMessage(
						websocket.CloseMessage,
						websocket.FormatCloseMessage(frame.closeCode, frame.closeReason),
					)
					// Brief grace so the remote TCP peer receives the close code before FIN/RST.
					select {
					case <-c.readDone:
					case <-time.After(100 * time.Millisecond):
					}
					return
				}
				_ = c.ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if err := c.ws.WriteMessage(websocket.TextMessage, frame.payload); err != nil {
					return
				}
			}
		}
	}()
}

func (c *deviceConn) SendJSON(v any) bool {
	raw, err := json.Marshal(v)
	if err != nil {
		return false
	}
	select {
	case <-c.stopCh:
		return false
	case <-c.writeDone:
		return false
	default:
	}
	select {
	case c.sendCh <- outboundFrame{payload: raw}:
		return true
	case <-c.stopCh:
		return false
	case <-c.writeDone:
		return false
	case <-time.After(250 * time.Millisecond):
		return false
	}
}

// CloseWithCode enqueues an RFC 6455 close frame (e.g. 4001-4005) strictly after any
// already-queued messages (such as control_command(pause) before 4005).
func (c *deviceConn) CloseWithCode(code int, reason string) {
	select {
	case <-c.writeDone:
		c.closeSocket()
		return
	default:
	}
	if !c.closingWithCode.CompareAndSwap(false, true) {
		return
	}
	frame := outboundFrame{
		isClose:     true,
		closeCode:   code,
		closeReason: reason,
	}
	select {
	case c.sendCh <- frame:
	case <-c.writeDone:
		c.closeSocket()
	case <-time.After(150 * time.Millisecond):
		c.CloseNow()
	}
}

// IsClosingWithCode reports whether a graceful RFC 6455 close frame has been queued.
func (c *deviceConn) IsClosingWithCode() bool {
	return c.closingWithCode.Load()
}

// WaitWriteDone waits up to timeout for writePump to finish flushing queued frames (e.g. close codes).
func (c *deviceConn) WaitWriteDone(timeout time.Duration) bool {
	select {
	case <-c.writeDone:
		return true
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c.writeDone:
		return true
	case <-timer.C:
		return false
	}
}

// CloseNow tears down the underlying socket immediately without waiting for close handshake
// (used for SIGSTOP heartbeat timeouts and server shutdown).
func (c *deviceConn) CloseNow() {
	c.stopOnce.Do(func() {
		close(c.stopCh)
	})
	c.closeSocket()
}

func (c *deviceConn) closeSocket() {
	c.closeOnce.Do(func() {
		_ = c.ws.Close()
	})
}
