package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/nothingdns/nothingdns/internal/protocol"
	"github.com/nothingdns/nothingdns/internal/util"
)

// digQueryTCP performs a single-shot DNS-over-TCP query (RFC 1035
// §4.2.2 two-byte length prefix) and returns the parsed response.
// Used by cmdDig when the UDP response has the TC bit set.
func digQueryTCP(addr string, query []byte) (*protocol.Message, error) {
	if len(query) > 0xffff {
		return nil, fmt.Errorf("tcp query too large: %d bytes (max 65535)", len(query))
	}
	want, err := protocol.UnpackMessage(query)
	if err != nil {
		return nil, fmt.Errorf("unpack tcp query: %w", err)
	}
	defer want.Release()

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial tcp %s: %w", addr, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}

	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(query)))
	if err := util.WriteFull(conn, prefix[:]); err != nil {
		return nil, fmt.Errorf("write tcp len-prefix: %w", err)
	}
	if err := util.WriteFull(conn, query); err != nil {
		return nil, fmt.Errorf("write tcp body: %w", err)
	}

	if _, err := io.ReadFull(conn, prefix[:]); err != nil {
		return nil, fmt.Errorf("read tcp len-prefix: %w", err)
	}
	respLen := binary.BigEndian.Uint16(prefix[:])
	if respLen == 0 {
		return nil, fmt.Errorf("tcp response empty")
	}
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, fmt.Errorf("read tcp body: %w", err)
	}
	m, err := protocol.UnpackMessage(respBuf)
	if err != nil {
		return nil, err
	}
	if !digResponseMatchesQuery(m, want) {
		m.Release()
		return nil, fmt.Errorf("tcp response does not match query")
	}
	return m, nil
}

// digResponseMatchesQuery validates the complete DNS transaction tuple used
// by dnsctl: response direction, ID and the echoed question. ID alone is only
// 16 bits and cannot distinguish a delayed or stray response for another name.
func digResponseMatchesQuery(resp, query *protocol.Message) bool {
	if resp == nil || query == nil || !resp.Header.Flags.QR || resp.Header.ID != query.Header.ID ||
		resp.Header.Flags.Opcode != query.Header.Flags.Opcode ||
		len(resp.Questions) != 1 || len(query.Questions) != 1 {
		return false
	}
	got, want := resp.Questions[0], query.Questions[0]
	return got != nil && want != nil && got.Name != nil && want.Name != nil &&
		got.QType == want.QType && got.QClass == want.QClass && got.Name.Equal(want.Name)
}

// digServerAddr returns the host:port to dial for a dig "@server" argument,
// defaulting to port 53 when no port is given.
//
// net.SplitHostPort is the correct way to detect a port. A naive
// `strings.Contains(addr, ":")` sees the colons that are part of a bare IPv6
// literal and wrongly concludes a port is already present, so
// `dig @2001:db8::1 example.com` handed the unbracketed literal to net.Dial
// and was rejected with "too many colons in address" — an IPv6 resolver could
// never be queried without spelling out an explicit port. A bare IPv6
// literal must also be bracketed before a port can be appended, because
// "2001:db8::1" + ":53" is still unparseable.
// isDigClass reports whether arg is a DNS class mnemonic rather than a record
// type. ANY and NONE are left alone: ANY is also the type that asks for every
// record.
func isDigClass(arg string) bool {
	switch strings.ToUpper(arg) {
	case "IN", "CH", "HS":
		return true
	}
	return false
}

func digServerAddr(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server // already host:port
	}
	switch {
	case strings.HasPrefix(server, "["):
		return server + ":53" // bracketed literal, no port: "[::1]" -> "[::1]:53"
	case strings.Contains(server, ":"):
		return "[" + server + "]:53" // bare IPv6 literal
	default:
		return server + ":53" // IPv4 address or hostname
	}
}

func cmdDig(args []string) error {
	// Parse dig-style arguments: [@server] <name> [<type>] [IN] [+dnssec] [+cd].
	// Anything this tool does not do is an error: silently dropping +short,
	// +tcp or a class gave the user an answer to a different question.
	var server string
	var qname string
	var qtypeStr string
	var qclassSeen bool
	var wantDNSSEC bool
	var checkingDisabled bool

	for _, arg := range args {
		switch {
		case strings.HasPrefix(arg, "@"):
			if server != "" || arg == "@" {
				return fmt.Errorf("unexpected argument %q: specify one nonempty @server", arg)
			}
			server = arg[1:]
		case strings.HasPrefix(arg, "+"):
			switch strings.ToLower(arg) {
			case "+dnssec":
				wantDNSSEC = true
			case "+cd":
				checkingDisabled = true
			default:
				return fmt.Errorf("unsupported option %s (dnsctl dig supports +dnssec and +cd)", arg)
			}
		case strings.HasPrefix(arg, "-"):
			// dig's own flags (-x, -p, -t, ...) and GNU long flags are not
			// supported; the server is "@server", not "--server".
			return fmt.Errorf("unsupported option %s (dnsctl dig takes @server, a name, a type, +dnssec and +cd)", arg)
		case qname == "":
			qname = arg
		case isDigClass(arg):
			// Queries are always class IN: accept IN, refuse the others.
			if !strings.EqualFold(arg, "IN") {
				return fmt.Errorf("query class %s is not supported (only IN)", strings.ToUpper(arg))
			}
			if qclassSeen {
				return fmt.Errorf("unexpected argument %q: the query class was already given", arg)
			}
			qclassSeen = true
		case qtypeStr == "":
			qtypeStr = strings.ToUpper(arg)
		default:
			return fmt.Errorf("unexpected argument %q (dnsctl dig takes one name and one type)", arg)
		}
	}

	if qname == "" {
		return fmt.Errorf("query name required: dnsctl dig [@server] <name> [<type>]")
	}
	if server == "" {
		server = "127.0.0.1"
	}
	if qtypeStr == "" {
		qtypeStr = "A"
	}

	// Resolve query type
	qtype, ok := protocol.StringToType[strings.ToUpper(qtypeStr)]
	if !ok {
		return fmt.Errorf("unsupported query type: %s", qtypeStr)
	}

	// Parse the query name
	if !strings.HasSuffix(qname, ".") {
		qname += "."
	}
	name, err := protocol.ParseName(qname)
	if err != nil {
		return fmt.Errorf("invalid name %q: %w", qname, err)
	}

	// Build query message
	msg := &protocol.Message{
		Header: protocol.Header{
			ID:      uint16(time.Now().UnixNano() & 0xFFFF),
			Flags:   protocol.NewQueryFlags(),
			QDCount: 1,
		},
		Questions: []*protocol.Question{
			{
				Name:   name,
				QType:  qtype,
				QClass: protocol.ClassIN,
			},
		},
	}

	// Set DO bit if DNSSEC requested. Use the protocol.SetEDNS0 helper
	// rather than open-coding the OPT record: that helper sets the
	// OPT owner name to root ("."), as RFC 6891 §6.1.2 requires.
	// The previous code attached the query name as the OPT owner,
	// which an RFC-strict resolver may reject as malformed (the wire
	// bytes are still parseable, but a peer that validates OPT owner
	// per spec sees a violation and may drop the EDNS0 option set
	// entirely — losing the DO bit and silently demoting the query
	// to a non-DNSSEC one).
	if wantDNSSEC {
		msg.SetEDNS0(4096, true)
	}
	msg.Header.Flags.CD = checkingDisabled

	// Pack message
	buf := make([]byte, 65535)
	n, err := msg.Pack(buf)
	if err != nil {
		return fmt.Errorf("packing query: %w", err)
	}

	// Send via UDP
	started := time.Now()
	addr := digServerAddr(server)
	conn, err := net.Dial("udp", addr)
	if err != nil {
		return fmt.Errorf("connecting to %s: %w", addr, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("setting deadline: %w", err)
	}
	if _, err := writePacket(conn, buf[:n]); err != nil {
		return fmt.Errorf("sending query: %w", err)
	}

	// Read response
	// F698: only a datagram that answers this query counts; a stray or
	// spoofed one (other ID, not a response) is skipped until the deadline.
	queryID := uint16(binary.BigEndian.Uint16(buf[:2]))
	respBuf := make([]byte, 65535)
	var resp *protocol.Message
	for resp == nil {
		respN, err := conn.Read(respBuf)
		if err != nil {
			return fmt.Errorf("reading response: %w", err)
		}
		m, err := protocol.UnpackMessage(respBuf[:respN])
		if err != nil {
			continue
		}
		if m.Header.ID != queryID || !digResponseMatchesQuery(m, msg) {
			m.Release()
			continue
		}
		resp = m
	}

	// RFC 1035 §4.2.1: if the UDP response has TC=1, the answer was
	// truncated and the caller is expected to retry over TCP. Real `dig`
	// does this automatically; without it our subcommand silently drops
	// records the daemon explicitly told us to refetch. Try once.
	if resp.Header.Flags.TC {
		if tcpResp, tcpErr := digQueryTCP(addr, buf[:n]); tcpErr == nil {
			resp.Release()
			resp = tcpResp
		} else {
			fmt.Fprintf(os.Stderr, ";; warning: UDP response truncated and TCP retry failed: %v\n", tcpErr)
		}
	}

	defer resp.Release()
	printDigResponse(qname, qtypeStr, server, addr, wantDNSSEC, resp, time.Since(started))
	return nil
}

func printDigResponse(qname, qtypeStr, server, addr string, wantDNSSEC bool, resp *protocol.Message, elapsed time.Duration) {
	fmt.Printf("; Query: %s %s @%s\n", qname, qtypeStr, server)
	if wantDNSSEC {
		fmt.Println("; +dnssec")
	}
	fmt.Println()

	// The OPT record extends the four-bit header response code.
	rcode := int(resp.Header.Flags.RCODE)
	if edns := protocol.ParseEDNS0Header(resp.GetOPT()); edns != nil {
		rcode |= int(edns.ExtendedRCODE) << 4
	}
	status := protocol.RcodeString(rcode)
	switch rcode {
	case protocol.RcodeBadVers:
		status = "BADVERS"
	case protocol.RcodeBadCookie:
		status = "BADCOOKIE"
	}
	fmt.Printf(";; ->>HEADER<<- opcode: QUERY, status: %s, id: %d\n",
		status, resp.Header.ID)
	fmt.Printf(";; flags: qr")
	if resp.Header.Flags.AA {
		fmt.Printf(" aa")
	}
	if resp.Header.Flags.TC {
		fmt.Printf(" tc")
	}
	if resp.Header.Flags.RD {
		fmt.Printf(" rd")
	}
	if resp.Header.Flags.RA {
		fmt.Printf(" ra")
	}
	if resp.Header.Flags.AD {
		fmt.Printf(" ad")
	}
	if resp.Header.Flags.CD {
		fmt.Printf(" cd")
	}
	fmt.Printf("; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
		resp.Header.QDCount, resp.Header.ANCount, resp.Header.NSCount, resp.Header.ARCount)
	fmt.Println()

	// Question section
	fmt.Println(";; QUESTION SECTION:")
	for _, q := range resp.Questions {
		printDigQuestion(q)
	}
	fmt.Println()

	// Answer section
	if len(resp.Answers) > 0 {
		fmt.Println(";; ANSWER SECTION:")
		for _, rr := range resp.Answers {
			printDigRR(rr)
		}
		fmt.Println()
	}

	// Authority section
	if len(resp.Authorities) > 0 {
		fmt.Println(";; AUTHORITY SECTION:")
		for _, rr := range resp.Authorities {
			printDigRR(rr)
		}
		fmt.Println()
	}

	// Additional section
	if len(resp.Additionals) > 0 {
		fmt.Println(";; ADDITIONAL SECTION:")
		for _, rr := range resp.Additionals {
			printDigRR(rr)
		}
		fmt.Println()
	}

	fmt.Printf(";; Query time: %d msec\n", elapsed.Milliseconds())
	// `addr` is the host:port we actually dialed (server, plus :53 if
	// the user didn't include one). Splitting it back out keeps the
	// dig-style "SERVER: host#port" output honest when a non-53 port
	// is in play (the previous hard-coded #53 lied to operators using
	// 5353/15353 for local testing).
	if host, port, splitErr := net.SplitHostPort(addr); splitErr == nil {
		fmt.Printf(";; SERVER: %s#%s\n", host, port)
	} else {
		fmt.Printf(";; SERVER: %s\n", addr)
	}
	fmt.Printf(";; WHEN: %s\n", time.Now().Format("Mon Jan 02 15:04:05 MST 2006"))
}

func printDigQuestion(q *protocol.Question) {
	if q == nil {
		fmt.Printf(";%s\t\t%s\t%s\n", "<nil>", "IN", "UNKNOWN")
		return
	}
	name := "<nil>"
	if q.Name != nil {
		name = q.Name.EscapedString()
	}
	fmt.Printf(";%s\t\t%s\t%s\n", name, protocol.ClassString(q.QClass), protocol.TypeString(q.QType))
}

func printDigRR(rr *protocol.ResourceRecord) {
	if rr == nil {
		fmt.Printf("%s\t%d\t%s\t%s\t%s\n", "<nil>", 0, "IN", "UNKNOWN", "; NODATA")
		return
	}
	if edns := protocol.ParseEDNS0Header(rr); edns != nil {
		flags := ""
		if edns.DO {
			flags = "do"
		}
		fmt.Printf("; OPT EDNS: version: %d, flags: %s, udp: %d\n", edns.Version, flags, edns.UDPSize)
		if options := formatDigRData(rr.Data); options != "" {
			fmt.Println(options)
		}
		return
	}
	name := "<nil>"
	if rr.Name != nil {
		name = rr.Name.EscapedString()
	}
	fmt.Printf("%s\t%d\t%s\t%s\t%s\n",
		name, rr.TTL, protocol.ClassString(rr.Class), protocol.TypeString(rr.Type), formatDigRData(rr.Data))
}

func formatDigRData(data protocol.RData) string {
	if isNilDigRData(data) {
		return "; NODATA"
	}
	return data.String()
}

func isNilDigRData(data protocol.RData) bool {
	if data == nil {
		return true
	}
	value := reflect.ValueOf(data)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func writePacket(conn net.Conn, data []byte) (int, error) {
	n, err := conn.Write(data)
	if err != nil {
		return n, err
	}
	if n != len(data) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
