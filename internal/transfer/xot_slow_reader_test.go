package transfer

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// deadlineConn counts the frames written under each write deadline.
type deadlineConn struct {
	net.Conn
	sinceDeadline, most, writes int
}

func (c *deadlineConn) SetWriteDeadline(time.Time) error { c.sinceDeadline = 0; return nil }
func (c *deadlineConn) Write(p []byte) (int, error) {
	c.writes++
	c.sinceDeadline++
	c.most = max(c.most, c.sinceDeadline)
	return len(p), nil
}

// One write deadline for a whole transfer cut off every zone that takes a slow
// secondary longer than that; the deadline is for each message (F1042).
func TestXoTWriteDeadlineIsPerMessage(t *testing.T) {
	var records []*protocol.ResourceRecord
	for i := range 500 {
		name, err := protocol.ParseName(fmt.Sprintf("h%d.example.", i))
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &protocol.ResourceRecord{Name: name, Type: protocol.TypeA, Class: protocol.ClassIN, TTL: 300, Data: &protocol.RDataA{Address: [4]byte{192, 0, 2, 1}}})
	}
	c := &deadlineConn{}
	if err := (&XoTServer{}).sendTransferStream(c, records, 1, nil); err != nil {
		t.Fatal(err)
	}
	if c.writes < 2 {
		t.Fatalf("%d writes, want several messages", c.writes)
	}
	if c.most != 1 {
		t.Fatalf("%d messages were written under one deadline, want 1", c.most)
	}
}
