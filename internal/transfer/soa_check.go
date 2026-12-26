package transfer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// querySOA asks the server for the zone's SOA over TCP: the refresh check of
// RFC 1034 §4.3.5, which spares a full transfer of an unchanged zone (F952).
// Only an authoritative answer counts and, with a key, only a signed one.
func (c *AXFRClient) querySOA(zoneName string, key *TSIGKey) (*protocol.ResourceRecord, error) {
	req, err := c.buildRequest(zoneName, protocol.TypeSOA, key)
	if err != nil {
		return nil, fmt.Errorf("building SOA query: %w", err)
	}
	var requestMAC []byte
	if key != nil {
		if requestMAC, err = TSIGRequestMAC(req); err != nil {
			return nil, fmt.Errorf("reading SOA query MAC: %w", err)
		}
	}
	conn, err := net.DialTimeout("tcp", c.server, c.timeout)
	if err != nil {
		return nil, fmt.Errorf("connecting to server: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, fmt.Errorf("setting deadline: %w", err)
	}
	if err := c.sendMessage(conn, req); err != nil {
		return nil, fmt.Errorf("sending SOA query: %w", err)
	}

	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, fmt.Errorf("reading SOA answer: %w", err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("reading SOA answer: %w", err)
	}
	// Not released: the caller keeps the SOA record.
	msg, err := protocol.UnpackMessage(buf)
	if err != nil {
		return nil, fmt.Errorf("unpacking SOA answer: %w", err)
	}
	if msg.Header.ID != req.Header.ID || !msg.Header.Flags.QR {
		return nil, errors.New("SOA answer does not match the query")
	}
	if key != nil {
		if err := newTSIGStreamVerifier(key, requestMAC).verify(msg); err != nil {
			return nil, fmt.Errorf("verifying SOA answer: %w", err)
		}
	}
	if msg.Header.Flags.RCODE != protocol.RcodeSuccess || !msg.Header.Flags.AA {
		return nil, fmt.Errorf("no authoritative SOA answer (rcode %d)", msg.Header.Flags.RCODE)
	}
	for _, rr := range msg.Answers {
		if rr == nil || rr.Type != protocol.TypeSOA || rr.Name == nil || !rr.Name.Equal(req.Questions[0].Name) {
			continue
		}
		if _, ok := rr.Data.(*protocol.RDataSOA); ok {
			return rr, nil
		}
	}
	return nil, errors.New("answer has no SOA record")
}

// isTimeout reports whether err comes from a wait that ran out.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// isDialError reports whether err comes from a connection that was never made.
func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}
