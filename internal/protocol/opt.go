package protocol

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Maximum number of EDNS0 options per OPT record to prevent memory exhaustion.
const MaxEDNS0Options = 64

// EDNS0Header contains the fixed fields from the OPT pseudo-record RData.
// The OPT record stores this information in the "class" and "TTL" fields.
type EDNS0Header struct {
	// UDPSize is the requestor's UDP payload size (stored in CLASS field)
	UDPSize uint16
	// ExtendedRCODE is the upper 8 bits of the extended RCODE (stored in TTL)
	ExtendedRCODE uint8
	// Version is the EDNS version (stored in TTL)
	Version uint8
	// DO bit indicates DNSSEC OK (stored in TTL)
	DO bool
	// Z is the reserved field (stored in TTL)
	Z uint16
}

// RDataOPT represents an EDNS(0) OPT pseudo-record (RFC 6891).
// OPT records have a variable-length options section.
type RDataOPT struct {
	// Options contains the EDNS(0) options
	Options []EDNS0Option
}

// EDNS0Option represents a single EDNS(0) option.
type EDNS0Option struct {
	Code uint16
	Data []byte
}

// Type returns TypeOPT.
func (r *RDataOPT) Type() uint16 { return TypeOPT }

// Pack serializes the OPT record options.
// Note: The OPT record header fields (UDPSize, ExtendedRCODE, Version, DO, Z)
// are stored in the ResourceRecord Class and TTL fields, not in RData.
func (r *RDataOPT) Pack(buf []byte, offset int) (int, error) {
	if r == nil {
		return 0, fmt.Errorf("nil OPT record")
	}
	if offset < 0 || offset > len(buf) {
		return 0, ErrBufferTooSmall
	}
	if len(r.Options) > MaxEDNS0Options {
		return 0, fmt.Errorf("too many EDNS0 options (max %d)", MaxEDNS0Options)
	}

	startOffset := offset

	for _, opt := range r.Options {
		// Option code (2 bytes)
		if offset+2 > len(buf) {
			return 0, ErrBufferTooSmall
		}
		PutUint16(buf[offset:], opt.Code)
		offset += 2

		// Option length (2 bytes). EDNS0 option length is a uint16 on
		// the wire (RFC 6891 §6.1.2); an option longer than 65535
		// bytes can't be represented at all, and silently casting
		// would emit a truncated length that the receiver decodes
		// as a short option, swallowing the rest of the buffer as
		// garbage. Refuse explicitly.
		optLen := len(opt.Data)
		if optLen > 0xFFFF {
			return 0, fmt.Errorf("EDNS0 option code %d data too large: %d bytes (max 65535)", opt.Code, optLen)
		}
		if offset+2 > len(buf) {
			return 0, ErrBufferTooSmall
		}
		PutUint16(buf[offset:], uint16(optLen))
		offset += 2

		// Option data
		if offset+optLen > len(buf) {
			return 0, ErrBufferTooSmall
		}
		copy(buf[offset:], opt.Data)
		offset += optLen
	}

	return offset - startOffset, nil
}

// Unpack deserializes the OPT record options.
func (r *RDataOPT) Unpack(buf []byte, offset int, rdlength uint16) (int, error) {
	if r == nil {
		return 0, fmt.Errorf("nil OPT record")
	}
	if offset < 0 || offset > len(buf) || int(rdlength) > len(buf)-offset {
		return 0, ErrBufferTooSmall
	}

	startOffset := offset
	endOffset := offset + int(rdlength)

	if endOffset > len(buf) {
		return 0, ErrBufferTooSmall
	}

	r.Options = nil
	for offset < endOffset {
		// Need at least 4 bytes for code + length
		if offset+4 > endOffset {
			return 0, fmt.Errorf("truncated EDNS0 option")
		}
		if len(r.Options) >= MaxEDNS0Options {
			return 0, fmt.Errorf("too many EDNS0 options (max %d)", MaxEDNS0Options)
		}

		opt := EDNS0Option{}
		opt.Code = Uint16(buf[offset:])
		offset += 2

		optLen := Uint16(buf[offset:])
		offset += 2

		if offset+int(optLen) > endOffset {
			return 0, fmt.Errorf("truncated EDNS0 option data")
		}

		opt.Data = make([]byte, optLen)
		copy(opt.Data, buf[offset:offset+int(optLen)])
		offset += int(optLen)

		r.Options = append(r.Options, opt)
	}

	return offset - startOffset, nil
}

// String returns a human-readable representation.
func (r *RDataOPT) String() string {
	if r == nil {
		return ""
	}

	var result string
	for i, opt := range r.Options {
		if i > 0 {
			result += " "
		}
		result += fmt.Sprintf("%s:%x", OptionCodeString(opt.Code), opt.Data)
	}
	return result
}

// Len returns the wire length.
func (r *RDataOPT) Len() int {
	if r == nil {
		return 0
	}

	length := 0
	for _, opt := range r.Options {
		length += 4 + len(opt.Data)
	}
	return length
}

// Copy creates a copy.
func (r *RDataOPT) Copy() RData {
	if r == nil {
		return nil
	}

	options := make([]EDNS0Option, len(r.Options))
	for i, opt := range r.Options {
		options[i] = EDNS0Option{
			Code: opt.Code,
			Data: append([]byte(nil), opt.Data...),
		}
	}
	return &RDataOPT{Options: options}
}

// AddOption adds an option to the OPT record.
func (r *RDataOPT) AddOption(code uint16, data []byte) {
	if r == nil {
		return
	}
	r.Options = append(r.Options, EDNS0Option{
		Code: code,
		Data: append([]byte(nil), data...),
	})
}

// GetOption returns the first option with the given code, or nil if not found.
func (r *RDataOPT) GetOption(code uint16) *EDNS0Option {
	if r == nil {
		return nil
	}
	for i := range r.Options {
		if r.Options[i].Code == code {
			return &r.Options[i]
		}
	}
	return nil
}

// RemoveOption removes all options with the given code.
func (r *RDataOPT) RemoveOption(code uint16) {
	if r == nil {
		return
	}
	filtered := r.Options[:0]
	for _, opt := range r.Options {
		if opt.Code != code {
			filtered = append(filtered, opt)
		}
	}
	r.Options = filtered
}

// ============================================================================
// Client Subnet (ECS) Support - RFC 7871
// ============================================================================

// EDNS0ClientSubnet represents the Client Subnet option (RFC 7871).
type EDNS0ClientSubnet struct {
	// Family is the address family (1 for IPv4, 2 for IPv6)
	Family uint16
	// SourcePrefixLength is the length of the source prefix
	SourcePrefixLength uint8
	// ScopePrefixLength is the length of the scope prefix (set by server)
	ScopePrefixLength uint8
	// Address is the client address (truncated to SourcePrefixLength)
	Address []byte
}

// NewEDNS0ClientSubnet creates a new Client Subnet option from an IP address.
func NewEDNS0ClientSubnet(ip net.IP, sourceBits uint8) *EDNS0ClientSubnet {
	// Determine family
	family := uint16(1) // IPv4
	addr := ip.To4()
	if addr == nil {
		family = 2 // IPv6
		addr = ip.To16()
	}

	if addr == nil {
		family = 1
		sourceBits = 0
	} else if maxPrefix, ok := ecsFamilyMaxPrefix(family); ok && int(sourceBits) > maxPrefix {
		sourceBits = uint8(maxPrefix)
	}

	// Calculate how many bytes we need for the prefix
	numBytes := int((sourceBits + 7) / 8)
	if numBytes > len(addr) {
		numBytes = len(addr)
	}

	// Copy the prefix bytes
	address := make([]byte, numBytes)
	copy(address, addr[:numBytes])

	// Mask the last byte if prefix doesn't end on a byte boundary
	if sourceBits%8 != 0 && numBytes > 0 {
		mask := byte(0xFF << (8 - sourceBits%8))
		address[numBytes-1] &= mask
	}

	return &EDNS0ClientSubnet{
		Family:             family,
		SourcePrefixLength: sourceBits,
		ScopePrefixLength:  0,
		Address:            address,
	}
}

// Pack serializes the Client Subnet option data.
func (e *EDNS0ClientSubnet) Pack() []byte {
	if e == nil {
		return nil
	}
	data := make([]byte, 4+len(e.Address))
	PutUint16(data[0:], e.Family)
	data[2] = e.SourcePrefixLength
	data[3] = e.ScopePrefixLength
	copy(data[4:], e.Address)
	return data
}

// UnpackEDNS0ClientSubnet deserializes the Client Subnet option data.
func UnpackEDNS0ClientSubnet(data []byte) (*EDNS0ClientSubnet, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("truncated ECS option")
	}

	e := &EDNS0ClientSubnet{}
	e.Family = Uint16(data[0:])
	e.SourcePrefixLength = data[2]
	e.ScopePrefixLength = data[3]

	maxPrefix, ok := ecsFamilyMaxPrefix(e.Family)
	if !ok {
		return nil, fmt.Errorf("unsupported ECS address family: %d", e.Family)
	}
	if int(e.SourcePrefixLength) > maxPrefix {
		return nil, fmt.Errorf("invalid ECS source prefix length %d for family %d", e.SourcePrefixLength, e.Family)
	}
	if int(e.ScopePrefixLength) > maxPrefix {
		return nil, fmt.Errorf("invalid ECS scope prefix length %d for family %d", e.ScopePrefixLength, e.Family)
	}

	addressLen := len(data) - 4
	expectedLen := int(e.SourcePrefixLength+7) / 8
	if addressLen < expectedLen {
		return nil, fmt.Errorf("invalid ECS address length %d for source prefix %d", addressLen, e.SourcePrefixLength)
	}
	if addressLen > maxPrefix/8 {
		return nil, fmt.Errorf("invalid ECS address length %d for family %d", addressLen, e.Family)
	}

	if expectedLen > 0 {
		e.Address = make([]byte, expectedLen)
		copy(e.Address, data[4:4+expectedLen])
	}

	if unusedBits := e.SourcePrefixLength % 8; unusedBits != 0 && len(e.Address) > 0 {
		hostMask := byte(1<<(8-unusedBits) - 1)
		if e.Address[len(e.Address)-1]&hostMask != 0 {
			return nil, fmt.Errorf("invalid ECS address: host bits set beyond source prefix")
		}
	}
	for _, b := range data[4+expectedLen:] {
		if b != 0 {
			return nil, fmt.Errorf("invalid ECS address: trailing host octets set beyond source prefix")
		}
	}

	return e, nil
}

func ecsFamilyMaxPrefix(family uint16) (int, bool) {
	switch family {
	case 1:
		return 32, true
	case 2:
		return 128, true
	default:
		return 0, false
	}
}

// IP returns the address as a net.IP (with zero padding).
func (e *EDNS0ClientSubnet) IP() net.IP {
	if e == nil {
		return nil
	}
	var fullAddr []byte
	switch e.Family {
	case 1: // IPv4
		fullAddr = make([]byte, 4)
	case 2: // IPv6
		fullAddr = make([]byte, 16)
	default:
		return nil
	}
	copy(fullAddr, e.Address)
	return net.IP(fullAddr)
}

// String returns a human-readable representation.
func (e *EDNS0ClientSubnet) String() string {
	if e == nil {
		return ""
	}
	ip := e.IP()
	if ip == nil {
		return fmt.Sprintf("<invalid>/%d scope/%d", e.SourcePrefixLength, e.ScopePrefixLength)
	}
	addr, _ := netip.AddrFromSlice(ip)
	return fmt.Sprintf("%s/%d scope/%d", addr.String(), e.SourcePrefixLength, e.ScopePrefixLength)
}

// ToEDNS0Option converts the Client Subnet to an EDNS0Option.
func (e *EDNS0ClientSubnet) ToEDNS0Option() EDNS0Option {
	return EDNS0Option{
		Code: OptionCodeClientSubnet,
		Data: e.Pack(),
	}
}

// ============================================================================
// Name Server Identifier (NSID) Support - RFC 5001
// ============================================================================

// EDNS0NSID represents the NSID option (RFC 5001).
// NSID allows a DNS server to identify itself in responses.
type EDNS0NSID struct {
	// NSID is the server's identifier as a sequence of octets.
	// This is typically a human-readable string identifying the server.
	NSID []byte
}

// NewEDNS0NSID creates a new NSID option with the given identifier.
func NewEDNS0NSID(identifier string) *EDNS0NSID {
	return &EDNS0NSID{
		NSID: []byte(identifier),
	}
}

// NewEDNS0NSIDFromBytes creates a new NSID option from raw bytes.
func NewEDNS0NSIDFromBytes(nsid []byte) *EDNS0NSID {
	return &EDNS0NSID{
		NSID: append([]byte(nil), nsid...),
	}
}

// Pack serializes the NSID option to wire format.
func (e *EDNS0NSID) Pack() []byte {
	if e == nil {
		return nil
	}
	return e.NSID
}

// UnpackEDNS0NSID deserializes an NSID option from wire format data.
func UnpackEDNS0NSID(data []byte) (*EDNS0NSID, error) {
	return &EDNS0NSID{
		NSID: append([]byte(nil), data...),
	}, nil
}

// ToEDNS0Option converts the NSID to an EDNS0Option.
func (e *EDNS0NSID) ToEDNS0Option() EDNS0Option {
	return EDNS0Option{
		Code: OptionCodeNSID,
		Data: e.Pack(),
	}
}

// String returns a human-readable representation of the NSID.
func (e *EDNS0NSID) String() string {
	if e == nil {
		return ""
	}
	return string(e.NSID)
}

// ============================================================================
// Extended DNS Error (EDE) Support - RFC 8914
// ============================================================================

// EDNS0ExtendedError represents an Extended DNS Error (RFC 8914).
// EDE provides additional error information beyond the RCODE via EDNS0 option code 15.
type EDNS0ExtendedError struct {
	// InfoCode is the EDE info code (0-65535) identifying the error type.
	InfoCode uint16
	// ExtraText is optional human-readable UTF-8 text providing additional context.
	ExtraText string
}

// NewEDNS0ExtendedError creates a new Extended DNS Error with the given info code and text.
func NewEDNS0ExtendedError(infoCode uint16, extraText string) *EDNS0ExtendedError {
	return &EDNS0ExtendedError{
		InfoCode:  infoCode,
		ExtraText: extraText,
	}
}

// Pack serializes the Extended DNS Error to wire format.
// Wire format: 2-byte info code (big-endian) followed by optional UTF-8 extra text.
func (e *EDNS0ExtendedError) Pack() []byte {
	if e == nil {
		return nil
	}
	data := make([]byte, 2+len(e.ExtraText))
	PutUint16(data[0:], e.InfoCode)
	if len(e.ExtraText) > 0 {
		copy(data[2:], e.ExtraText)
	}
	return data
}

// UnpackEDNS0ExtendedError deserializes an Extended DNS Error from wire format data.
func UnpackEDNS0ExtendedError(data []byte) (*EDNS0ExtendedError, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("truncated EDE option: need at least 2 bytes, got %d", len(data))
	}

	e := &EDNS0ExtendedError{}
	e.InfoCode = Uint16(data[0:])

	if len(data) > 2 {
		e.ExtraText = string(data[2:])
	}

	return e, nil
}

// ToEDNS0Option converts the Extended DNS Error to an EDNS0Option.
func (e *EDNS0ExtendedError) ToEDNS0Option() EDNS0Option {
	return EDNS0Option{
		Code: OptionCodeExtendedError,
		Data: e.Pack(),
	}
}

// String returns a human-readable representation of the Extended DNS Error.
func (e *EDNS0ExtendedError) String() string {
	if e == nil {
		return ""
	}
	name := EDEInfoCodeString(e.InfoCode)
	if e.ExtraText != "" {
		return fmt.Sprintf("%s (%d): %s", name, e.InfoCode, e.ExtraText)
	}
	return fmt.Sprintf("%s (%d)", name, e.InfoCode)
}

// EDEInfoCodeString returns the human-readable name for an EDE info code.
func EDEInfoCodeString(code uint16) string {
	switch code {
	case EDEOtherError:
		return "Other Error"
	case EDEUnsupportedDNSKEYAlgo:
		return "Unsupported DNSKEY Algorithm"
	case EDEUnsupportedDSDigest:
		return "Unsupported DS Digest Type"
	case EDEStaleAnswer:
		return "Stale Answer"
	case EDEForgedAnswer:
		return "Forged Answer"
	case EDEDNSSECIndeterminate:
		return "DNSSEC Indeterminate"
	case EDEDNSSECBogus:
		return "DNSSEC Bogus"
	case EDESignatureExpired:
		return "Signature Expired"
	case EDESignatureNotYetValid:
		return "Signature Not Yet Valid"
	case EDEDNSKEYMissing:
		return "DNSKEY Missing"
	case EDERRSIGsMissing:
		return "RRSIGs Missing"
	case EDENoZoneKeyBitSet:
		return "No Zone Key Bit Set"
	case EDENSECMissing:
		return "NSEC Missing"
	case EDECachedError:
		return "Cached Error"
	case EDENotReady:
		return "Not Ready"
	case EDEBlocked:
		return "Blocked"
	case EDECensored:
		return "Censored"
	case EDEFiltered:
		return "Filtered"
	case EDEProhibited:
		return "Prohibited"
	case EDEStaleNXDOMAIN:
		return "Stale NXDOMAIN Answer"
	case EDENotAuthoritative:
		return "Not Authoritative"
	case EDENotSupported:
		return "Not Supported"
	case EDENoReachableAuthority:
		return "No Reachable Authority"
	case EDENetworkError:
		return "Network Error"
	case EDEInvalidData:
		return "Invalid Data"
	case EDESignatureExpiredBefore:
		return "Signature Expired before Valid"
	case EDETooEarly:
		return "Too Early"
	case EDEUnsupportedNSEC3Iter:
		return "Unsupported NSEC3 Iterations Value"
	case EDEUnableToConformPolicy:
		return "Unable to conform to policy"
	case EDESynthesized:
		return "Synthesized"
	case EDEInvalidQueryType:
		return "Invalid Query Type"
	default:
		return fmt.Sprintf("EDE%d", code)
	}
}

// AddExtendedError adds an Extended DNS Error option to a message.
// If the message already has an OPT record, the EDE option is appended to it.
// If no OPT record exists, one is created with a default UDP payload size of 4096.
func AddExtendedError(msg *Message, infoCode uint16, extraText string) {
	if msg == nil {
		return
	}

	ede := NewEDNS0ExtendedError(infoCode, extraText)
	opt := msg.GetOPT()

	if opt == nil {
		// Create a new OPT record with sensible defaults
		msg.SetEDNS0(4096, false)
		opt = msg.GetOPT()
	}

	if opt == nil {
		return
	}
	optData, ok := opt.Data.(*RDataOPT)
	if !ok {
		optData = &RDataOPT{}
		opt.Data = optData
	}
	edeOption := ede.ToEDNS0Option()
	optData.AddOption(edeOption.Code, edeOption.Data)
}

// ============================================================================
// CHAIN Queries Support - RFC 7901
// ============================================================================

// EDNS0Chain represents a CHAIN option (RFC 7901). The wire payload contains
// either no name (capability discovery) or exactly one closest trust point.
// ChainNS is retained as a slice for API compatibility, but conformant values
// therefore contain at most one entry.
type EDNS0Chain struct {
	// ChainNS contains the list of nameservers in the chain
	ChainNS []string
}

// NewEDNS0Chain creates a new CHAIN option with the given chain.
func NewEDNS0Chain(chainNS []string) *EDNS0Chain {
	return &EDNS0Chain{
		ChainNS: append([]string(nil), chainNS...),
	}
}

// Pack serializes the CHAIN option to wire format.
func (e *EDNS0Chain) Pack() []byte {
	if e == nil {
		return nil
	}
	if len(e.ChainNS) == 0 {
		return nil
	}
	if len(e.ChainNS) != 1 {
		return nil
	}
	name, err := ParseName(e.ChainNS[0])
	if err != nil {
		return nil
	}
	defer name.Release()
	return name.CanonicalWire()
}

// UnpackEDNS0Chain deserializes a CHAIN option from wire format data.
func UnpackEDNS0Chain(data []byte) (*EDNS0Chain, error) {
	if len(data) == 0 {
		return &EDNS0Chain{ChainNS: []string{}}, nil
	}

	// RFC 7901 forbids compression and requires the one FQDN to occupy the
	// entire payload. Validate label boundaries before using the general name
	// decoder so a pointer or a second name cannot be accepted as an alias.
	offset := 0
	for {
		if offset >= len(data) {
			return nil, fmt.Errorf("truncated CHAIN option")
		}
		labelLen := int(data[offset])
		if labelLen > MaxLabelLength {
			return nil, fmt.Errorf("invalid compressed or oversized CHAIN label")
		}
		offset++
		if labelLen == 0 {
			break
		}
		if offset+labelLen > len(data) {
			return nil, fmt.Errorf("truncated CHAIN option")
		}
		offset += labelLen
	}
	if offset != len(data) {
		return nil, fmt.Errorf("trailing data in CHAIN option")
	}
	name, consumed, err := UnpackName(data, 0)
	if err != nil {
		return nil, fmt.Errorf("invalid CHAIN closest trust point: %w", err)
	}
	defer name.Release()
	if consumed != len(data) {
		return nil, fmt.Errorf("invalid CHAIN closest trust point length")
	}
	return &EDNS0Chain{ChainNS: []string{name.String()}}, nil
}

// wireNameToString converts wire format name back to presentation format.
func wireNameToString(wire []byte) string {
	if len(wire) == 0 {
		return ""
	}

	var labels []string
	offset := 0

	for offset < len(wire) {
		length := int(wire[offset])
		if length == 0 {
			break
		}
		offset++
		if offset+length > len(wire) {
			break
		}
		label := string(wire[offset : offset+length])
		labels = append(labels, label)
		offset += length
	}

	if len(labels) == 0 {
		return "."
	}

	result := strings.Join(labels, ".") + "."
	return result
}

// ToEDNS0Option converts the CHAIN option to an EDNS0Option.
func (e *EDNS0Chain) ToEDNS0Option() EDNS0Option {
	return EDNS0Option{
		Code: OptionCodeChain,
		Data: e.Pack(),
	}
}

// String returns a human-readable representation of the CHAIN option.
func (e *EDNS0Chain) String() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("CHAIN{%v}", e.ChainNS)
}

// ============================================================================
// Helper Functions
// ============================================================================

// OptionCodeString returns a human-readable name for an option code.
func OptionCodeString(code uint16) string {
	switch code {
	case OptionCodeLLQ:
		return "LLQ"
	case OptionCodeUL:
		return "UL"
	case OptionCodeDAU:
		return "DAU"
	case OptionCodeDHU:
		return "DHU"
	case OptionCodeN3U:
		return "N3U"
	case OptionCodeKeyTag:
		return "KEYTAG"
	case OptionCodeNSID:
		return "NSID"
	case OptionCodeClientSubnet:
		return "ECS"
	case OptionCodeExpire:
		return "EXPIRE"
	case OptionCodeCookie:
		return "COOKIE"
	case OptionCodeTCPKeepalive:
		return "TCPKEEPALIVE"
	case OptionCodePadding:
		return "PADDING"
	case OptionCodeChain:
		return "CHAIN"
	case OptionCodeExtendedError:
		return "EDE"
	default:
		return fmt.Sprintf("OPTION%d", code)
	}
}

// ParseEDNS0Header extracts EDNS0 information from a ResourceRecord.
// The OPT record uses the CLASS field for UDP payload size and TTL for extended info.
func ParseEDNS0Header(rr *ResourceRecord) *EDNS0Header {
	if rr == nil || rr.Type != TypeOPT {
		return nil
	}

	h := &EDNS0Header{}

	// UDP payload size is stored in the Class field
	h.UDPSize = rr.Class

	// Extended fields are stored in the TTL field
	ttl := rr.TTL
	h.ExtendedRCODE = uint8(ttl >> 24)
	h.Version = uint8((ttl >> 16) & 0xFF)
	h.DO = (ttl & 0x8000) != 0
	h.Z = uint16(ttl & 0x7FFF)

	return h
}

// BuildEDNSTTL builds the TTL field for an OPT record from EDNS0 header info.
func BuildEDNSTTL(extendedRCode, version uint8, do bool, z uint16) uint32 {
	ttl := uint32(extendedRCode) << 24
	ttl |= uint32(version) << 16
	if do {
		ttl |= 0x8000
	}
	ttl |= uint32(z & 0x7FFF)
	return ttl
}
