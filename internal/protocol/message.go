package protocol

import (
	"encoding/binary"
	"fmt"
	"sync"
)

// Maximum number of records per section to prevent memory exhaustion DoS.
// RFC 1035 allows up to 65535 per section, but real-world DNS never exceeds ~100.
// These limits are enforced during wire format unpacking.
const (
	MaxQuestions   = 256
	MaxAnswers     = 512
	MaxAuthorities = 512
	MaxAdditionals = 512
	MaxRecords     = MaxQuestions + MaxAnswers + MaxAuthorities + MaxAdditionals
)

// Message represents a complete DNS message (RFC 1035).
//
// RawBody is only populated for DSO messages (OPCODE 6, RFC 8490 §5.2),
// whose body is an opaque TLV stream sitting directly after the header
// rather than the conventional Question / Answer / Authority / Additional
// sections. For all other opcodes RawBody is nil.
type Message struct {
	Header      Header
	Questions   []*Question
	Answers     []*ResourceRecord
	Authorities []*ResourceRecord
	Additionals []*ResourceRecord

	// RawBody is the byte slice of the DSO TLV stream (header excluded).
	// Populated by UnpackMessage when Header.Flags.Opcode == OpcodeDSO.
	RawBody []byte

	// TSIGSignedWire is the message exactly as received, for TSIG
	// verification (RFC 8945 §5.3: the MAC covers the bytes on the wire, not a
	// re-encoding of them — a peer that compresses names in RDATA, as BIND does
	// for CNAME/MX/NS/PTR targets, packs differently from Pack). UnpackMessage
	// fills it when the message ends in a TSIG record: the wire bytes up to
	// that record with ARCOUNT decremented. A caller that verifies an unsigned
	// message of a multi-message exchange sets it to the whole received packet.
	// Nil for hand-built messages.
	TSIGSignedWire []byte

	// poolState tracks pool ownership. Only a Message handed out by
	// messagePool (UnpackMessage / AcquireMessage) is msgPoolLive and may be
	// returned by Release. The zero value (msgNotPooled) marks a Message built
	// any other way (struct literal, NewMessage, NewQuery, Copy): its section
	// slices may alias another live Message (reply()-style
	// `&Message{Questions: query.Questions}`), so Release must never zero its
	// entries or Put its backing arrays into the pool (F592). msgInPool makes a
	// repeated Release a no-op instead of a second Put that would hand the
	// same *Message to two later callers (F103).
	poolState uint8
}

const (
	msgNotPooled uint8 = iota // not from messagePool: Release is a no-op
	msgPoolLive               // obtained from messagePool, owned by the caller
	msgInPool                 // Released, sitting in messagePool
)

// NewMessage creates a new DNS message with the given header.
func NewMessage(header Header) *Message {
	return &Message{
		Header:      header,
		Questions:   make([]*Question, 0),
		Answers:     make([]*ResourceRecord, 0),
		Authorities: make([]*ResourceRecord, 0),
		Additionals: make([]*ResourceRecord, 0),
	}
}

// NewQuery creates a new DNS query message.
func NewQuery(id uint16, name string, qtype uint16) (*Message, error) {
	msg := &Message{
		Header: Header{
			ID:      id,
			Flags:   NewQueryFlags(),
			QDCount: 1,
		},
		Questions:   make([]*Question, 0, 1),
		Answers:     make([]*ResourceRecord, 0),
		Authorities: make([]*ResourceRecord, 0),
		Additionals: make([]*ResourceRecord, 0),
	}

	q, err := NewQuestion(name, qtype, ClassIN)
	if err != nil {
		return nil, err
	}
	msg.Questions = append(msg.Questions, q)

	return msg, nil
}

// IsQuery returns true if this is a query message.
func (m *Message) IsQuery() bool {
	if m == nil {
		return false
	}
	return !m.Header.Flags.QR
}

// IsResponse returns true if this is a response message.
func (m *Message) IsResponse() bool {
	if m == nil {
		return false
	}
	return m.Header.Flags.QR
}

// SetResponse converts this message to a response with the given RCODE.
func (m *Message) SetResponse(rcode uint8) {
	if m == nil {
		return
	}
	m.Header.SetResponse(rcode)
}

// AddQuestion adds a question to the message.
func (m *Message) AddQuestion(q *Question) {
	if m == nil {
		return
	}
	m.Questions = append(m.Questions, q)
	m.Header.QDCount = uint16(len(m.Questions))
}

// AddAnswer adds an answer record to the message.
func (m *Message) AddAnswer(rr *ResourceRecord) {
	if m == nil {
		return
	}
	m.Answers = append(m.Answers, rr)
	m.Header.ANCount = uint16(len(m.Answers))
}

// AddAuthority adds an authority record to the message.
func (m *Message) AddAuthority(rr *ResourceRecord) {
	if m == nil {
		return
	}
	m.Authorities = append(m.Authorities, rr)
	m.Header.NSCount = uint16(len(m.Authorities))
}

// AddAdditional adds an additional record to the message.
func (m *Message) AddAdditional(rr *ResourceRecord) {
	if m == nil {
		return
	}
	m.Additionals = append(m.Additionals, rr)
	m.Header.ARCount = uint16(len(m.Additionals))
}

// GetOPT returns the OPT record from the additional section, or nil if not present.
func (m *Message) GetOPT() *ResourceRecord {
	if m == nil {
		return nil
	}
	for _, rr := range m.Additionals {
		if rr != nil && rr.Type == TypeOPT {
			return rr
		}
	}
	return nil
}

// SetEDNS0 adds an OPT record for EDNS0 support.
func (m *Message) SetEDNS0(udpPayloadSize uint16, do bool) {
	if m == nil {
		return
	}
	// Remove invalid entries and existing OPT records before appending the new one.
	additionals := m.Additionals[:0]
	for _, rr := range m.Additionals {
		if rr == nil || rr.Type == TypeOPT {
			continue
		}
		additionals = append(additionals, rr)
	}
	m.Additionals = additionals

	// Build the TTL field with DO bit and version 0
	ttl := BuildEDNSTTL(0, 0, do, 0)

	opt := &ResourceRecord{
		Name:  NewName([]string{}, true), // Root name for OPT
		Type:  TypeOPT,
		Class: udpPayloadSize, // UDP payload size goes in Class field
		TTL:   ttl,
		Data:  &RDataOPT{},
	}

	m.AddAdditional(opt)
}

// WireLength returns the total length of the message in wire format.
func (m *Message) WireLength() int {
	if m == nil {
		return 0
	}
	length := HeaderLen
	if m.Header.Flags.Opcode == OpcodeDSO {
		return length + len(m.RawBody)
	}

	for _, q := range m.Questions {
		length += q.WireLength()
	}
	for _, rr := range m.Answers {
		length += rr.WireLength()
	}
	for _, rr := range m.Authorities {
		length += rr.WireLength()
	}
	for _, rr := range m.Additionals {
		length += rr.WireLength()
	}

	return length
}

// compressionPool reuses compression maps across Pack calls to avoid allocation.
var compressionPool = sync.Pool{
	New: func() any {
		return make(map[string]int, 16)
	},
}

// messagePool reuses *Message instances across UnpackMessage calls. The
// pre-allocated section slices stay attached to the Message between uses
// so their backing arrays are reused, eliminating slice allocs as well as
// the *Message alloc when callers Release() after handling. Capacities
// reflect typical DNS responses: 1 question, a few answers, a small
// authority section, and 1 additional (often the OPT record).
var messagePool = sync.Pool{
	New: func() any {
		return &Message{
			Questions:   make([]*Question, 0, 1),
			Answers:     make([]*ResourceRecord, 0, 4),
			Authorities: make([]*ResourceRecord, 0, 2),
			Additionals: make([]*ResourceRecord, 0, 1),
		}
	},
}

// AcquireMessage returns a pooled *Message with all sections reset to zero
// length. Call Release() when done to return it to the pool.
func AcquireMessage() *Message {
	m := messagePool.Get().(*Message)
	m.poolState = msgPoolLive
	m.reset()
	return m
}

// reset clears all fields to their zero values without deallocating backing
// slices or the struct itself. Used by AcquireMessage to prepare a pooled
// instance for fresh use; callers must call Release() when done.
func (m *Message) reset() {
	m.Header = Header{}
	m.Questions = m.Questions[:0]
	m.Answers = m.Answers[:0]
	m.Authorities = m.Authorities[:0]
	m.Additionals = m.Additionals[:0]
	m.RawBody = nil
	m.TSIGSignedWire = nil
}

// Release returns the Message to the internal pool so its struct and
// section-slice backing arrays can be reused by a future UnpackMessage.
// After calling Release the Message and any sub-objects (Questions,
// Answers, Authorities, Additionals, and their nested Names/RData) MUST
// NOT be accessed — the pointers may be reissued to a different request.
//
// If the Message (or parts of it) outlives the request — e.g. cached or
// queued for later — call Copy() before Release(). It's safe to call
// Release on a nil Message.
//
// Release only recycles Messages obtained from UnpackMessage or
// AcquireMessage; for any other Message (struct literal, NewMessage,
// NewQuery, Copy) it is a no-op, so a hand-built Message that shares
// section slices with a live Message can never corrupt it or inject those
// slices into the pool (F592). Do not copy a pooled Message by value
// (`*dst = *src`): the copy would carry src's pool ownership.
//
// Phase 3A: only the *Message and its section-slice backing arrays are
// pooled. Per-record structs (Question, ResourceRecord, Name, label
// slices, RData) still allocate fresh on Unpack and are reclaimed by GC
// after Release nils them in the slice.
func (m *Message) Release() {
	if m == nil || m.poolState != msgPoolLive {
		// nil, already Released (F103), or never obtained from the pool
		// (F592): a hand-built Message's slices may be shared with a live
		// Message, so it is left to the GC untouched.
		return
	}
	for i := range m.Questions {
		if m.Questions[i] != nil {
			m.Questions[i].Release()
			m.Questions[i] = nil
		}
	}
	m.Questions = m.Questions[:0]
	for i := range m.Answers {
		if m.Answers[i] != nil {
			m.Answers[i].Release()
			m.Answers[i] = nil
		}
	}
	m.Answers = m.Answers[:0]
	for i := range m.Authorities {
		if m.Authorities[i] != nil {
			m.Authorities[i].Release()
			m.Authorities[i] = nil
		}
	}
	m.Authorities = m.Authorities[:0]
	for i := range m.Additionals {
		if m.Additionals[i] != nil {
			m.Additionals[i].Release()
			m.Additionals[i] = nil
		}
	}
	m.Additionals = m.Additionals[:0]
	m.Header = Header{}
	// Clear the DSO body reference so a Released-but-not-yet-Reused
	// message in the pool doesn't keep a (potentially large) TLV
	// stream alive. UnpackMessage also nils this on each Get, but
	// nil-on-Release is the right symmetric place for it — the
	// window between Put and Get can be arbitrarily long under
	// light load.
	m.RawBody = nil
	m.TSIGSignedWire = nil
	m.poolState = msgInPool
	messagePool.Put(m)
}

// Pack serializes the DNS message to wire format.
func (m *Message) Pack(buf []byte) (int, error) {
	if m == nil {
		return 0, fmt.Errorf("nil message")
	}
	// Update header counts
	if err := m.updateHeaderCounts(); err != nil {
		return 0, err
	}

	// Check buffer size
	if len(buf) < m.WireLength() {
		return 0, ErrBufferTooSmall
	}

	// Pack header
	if err := m.Header.Pack(buf[:HeaderLen]); err != nil {
		return 0, fmt.Errorf("packing header: %w", err)
	}
	offset := HeaderLen
	if m.Header.Flags.Opcode == OpcodeDSO {
		copy(buf[offset:], m.RawBody)
		return offset + len(m.RawBody), nil
	}

	// Compression map for name compression (pooled to avoid per-call allocation)
	compression := compressionPool.Get().(map[string]int)
	defer func() {
		clear(compression)
		compressionPool.Put(compression)
	}()

	// Pack questions
	for _, q := range m.Questions {
		n, err := q.Pack(buf, offset, compression)
		if err != nil {
			return 0, fmt.Errorf("packing question: %w", err)
		}
		offset += n
	}

	// Pack answers
	for _, rr := range m.Answers {
		n, err := rr.Pack(buf, offset, compression)
		if err != nil {
			return 0, fmt.Errorf("packing answer: %w", err)
		}
		offset += n
	}

	// Pack authorities
	for _, rr := range m.Authorities {
		n, err := rr.Pack(buf, offset, compression)
		if err != nil {
			return 0, fmt.Errorf("packing authority: %w", err)
		}
		offset += n
	}

	// Pack additionals
	for _, rr := range m.Additionals {
		n, err := rr.Pack(buf, offset, compression)
		if err != nil {
			return 0, fmt.Errorf("packing additional: %w", err)
		}
		offset += n
	}

	return offset, nil
}

func (m *Message) updateHeaderCounts() error {
	if m == nil {
		return fmt.Errorf("nil message")
	}
	if m.Header.Flags.Opcode == OpcodeDSO {
		m.Header.QDCount = 0
		m.Header.ANCount = 0
		m.Header.NSCount = 0
		m.Header.ARCount = 0
		return nil
	}
	if err := validateQuestionsForPack(m.Questions); err != nil {
		return err
	}
	if err := validateResourceRecordsForPack("answer", m.Answers); err != nil {
		return err
	}
	if err := validateResourceRecordsForPack("authority", m.Authorities); err != nil {
		return err
	}
	if err := validateResourceRecordsForPack("additional", m.Additionals); err != nil {
		return err
	}

	qd, err := sectionCount("questions", len(m.Questions))
	if err != nil {
		return err
	}
	an, err := sectionCount("answers", len(m.Answers))
	if err != nil {
		return err
	}
	ns, err := sectionCount("authorities", len(m.Authorities))
	if err != nil {
		return err
	}
	ar, err := sectionCount("additionals", len(m.Additionals))
	if err != nil {
		return err
	}
	m.Header.QDCount = qd
	m.Header.ANCount = an
	m.Header.NSCount = ns
	m.Header.ARCount = ar
	return nil
}

func sectionCount(section string, n int) (uint16, error) {
	if n > 0xffff {
		return 0, fmt.Errorf("too many %s: %d (max 65535)", section, n)
	}
	return uint16(n), nil
}

func validateQuestionsForPack(questions []*Question) error {
	for i, q := range questions {
		if q == nil {
			return fmt.Errorf("nil question at index %d", i)
		}
		if q.Name == nil {
			return fmt.Errorf("nil question name at index %d", i)
		}
	}
	return nil
}

func validateResourceRecordsForPack(section string, records []*ResourceRecord) error {
	for i, rr := range records {
		if rr == nil {
			return fmt.Errorf("nil %s record at index %d", section, i)
		}
		if rr.Name == nil {
			return fmt.Errorf("nil %s record name at index %d", section, i)
		}
		if isNilRData(rr.Data) {
			return fmt.Errorf("nil %s record data at index %d", section, i)
		}
	}
	return nil
}

// Unpack deserializes a DNS message from wire format. The returned
// Message is drawn from a sync.Pool; callers that no longer need the
// Message after handling SHOULD call (*Message).Release() to return it
// to the pool. Failure to Release just falls back to GC reclamation —
// no leak, only a missed pooling opportunity.
func UnpackMessage(buf []byte) (*Message, error) {
	return unpackMessage(buf, MaxAnswers)
}

// UnpackTransferMessage is UnpackMessage for the messages of a zone transfer,
// which may hold as many answer records as fit (RFC 5936 §2.2). With small
// records that is far more than MaxAnswers (F1055).
func UnpackTransferMessage(buf []byte) (*Message, error) {
	return unpackMessage(buf, 0xffff)
}

func unpackMessage(buf []byte, maxAnswers int) (*Message, error) {
	if len(buf) < HeaderLen {
		return nil, ErrBufferTooSmall
	}

	msg := messagePool.Get().(*Message)
	msg.poolState = msgPoolLive
	msg.RawBody = nil
	msg.TSIGSignedWire = nil
	// Enforce the zero-length section invariant at Get. Release() truncates
	// before Put, but pooled messages have been observed carrying leftover
	// Questions across pool cycles (a user mutating a message after
	// Release), which made UnpackMessage return duplicate questions for
	// single-question wire messages. Truncating here makes unpacking
	// correct regardless of prior-user discipline; dropped leftover
	// entries are simply unreferenced and GC-reclaimed.
	msg.Questions = msg.Questions[:0]
	msg.Answers = msg.Answers[:0]
	msg.Authorities = msg.Authorities[:0]
	msg.Additionals = msg.Additionals[:0]

	// Unpack header
	if err := msg.Header.Unpack(buf[:HeaderLen]); err != nil {
		msg.Release()
		return nil, fmt.Errorf("unpacking header: %w", err)
	}
	offset := HeaderLen

	// RFC 8490 §5.2: DSO messages do not use the conventional QD/AN/NS/AR
	// sections. The body that follows the header is an opaque TLV stream.
	// Capture it as RawBody and return early; section counts MUST be zero
	// for a conformant DSO message but we don't enforce that here — strict
	// validation is the DSO layer's responsibility.
	if msg.Header.Flags.Opcode == OpcodeDSO {
		if len(buf) > HeaderLen {
			body := make([]byte, len(buf)-HeaderLen)
			copy(body, buf[HeaderLen:])
			msg.RawBody = body
		}
		return msg, nil
	}

	// Pooled section slices already exist (zero-length, with backing array
	// from the previous Release or the pool's New func). append() grows
	// them as needed; no per-call slice allocation in the steady state.

	// Unpack questions
	if int(msg.Header.QDCount) > MaxQuestions {
		msg.Release()
		return nil, fmt.Errorf("too many questions: %d (max %d)", msg.Header.QDCount, MaxQuestions)
	}
	for i := 0; i < int(msg.Header.QDCount); i++ {
		if offset >= len(buf) {
			msg.Release()
			return nil, ErrBufferTooSmall
		}
		q, n, err := UnpackQuestion(buf, offset)
		if err != nil {
			msg.Release()
			return nil, fmt.Errorf("unpacking question %d: %w", i, err)
		}
		msg.Questions = append(msg.Questions, q)
		offset += n
	}

	// Unpack answers
	if n := int(msg.Header.ANCount); n > maxAnswers {
		msg.Release()
		return nil, fmt.Errorf("too many answer records: %d (max %d)", n, maxAnswers)
	}
	for i := 0; i < int(msg.Header.ANCount); i++ {
		if offset >= len(buf) {
			msg.Release()
			return nil, ErrBufferTooSmall
		}
		rr, n, err := unpackResourceRecord(buf, offset, msg.Header.Flags.Opcode == OpcodeUpdate)
		if err != nil {
			msg.Release()
			return nil, fmt.Errorf("unpacking answer %d: %w", i, err)
		}
		msg.Answers = append(msg.Answers, rr)
		offset += n
	}

	// Unpack authorities
	if int(msg.Header.NSCount) > MaxAuthorities {
		msg.Release()
		return nil, fmt.Errorf("too many authority records: %d (max %d)", msg.Header.NSCount, MaxAuthorities)
	}
	for i := 0; i < int(msg.Header.NSCount); i++ {
		if offset >= len(buf) {
			msg.Release()
			return nil, ErrBufferTooSmall
		}
		rr, n, err := unpackResourceRecord(buf, offset, msg.Header.Flags.Opcode == OpcodeUpdate)
		if err != nil {
			msg.Release()
			return nil, fmt.Errorf("unpacking authority %d: %w", i, err)
		}
		msg.Authorities = append(msg.Authorities, rr)
		offset += n
	}

	// Unpack additionals
	if int(msg.Header.ARCount) > MaxAdditionals {
		msg.Release()
		return nil, fmt.Errorf("too many additional records: %d (max %d)", msg.Header.ARCount, MaxAdditionals)
	}
	for i := 0; i < int(msg.Header.ARCount); i++ {
		if offset >= len(buf) {
			msg.Release()
			return nil, ErrBufferTooSmall
		}
		start := offset
		rr, n, err := UnpackResourceRecord(buf, offset)
		if err != nil {
			msg.Release()
			return nil, fmt.Errorf("unpacking additional %d: %w", i, err)
		}
		msg.Additionals = append(msg.Additionals, rr)
		offset += n
		if rr.Type == TypeTSIG && i == int(msg.Header.ARCount)-1 {
			wire := append([]byte(nil), buf[:start]...)
			binary.BigEndian.PutUint16(wire[10:12], msg.Header.ARCount-1)
			msg.TSIGSignedWire = wire
		}
	}

	// Every byte in an ordinary DNS message must belong to one of the
	// sections declared by the header. Ignoring a suffix creates an ambiguous
	// message boundary and is especially unsafe for TSIG, whose MAC input is
	// the exact received wire message with only the final TSIG RR removed.
	// DSO messages returned earlier because their entire suffix is RawBody.
	if offset != len(buf) {
		msg.Release()
		return nil, fmt.Errorf("trailing data after DNS sections: %d bytes", len(buf)-offset)
	}

	// RFC 6891 §6.1.3: the OPT record's TTL carries the EDNS EXTENDED-RCODE
	// in its upper 8 bits. The header only holds the low nibble, so the full
	// response code is (EXTENDED-RCODE << 4) | nibble. Combine here so
	// consumers (resolvers, stubs, validators) see BADVERS/BADCOOKIE/etc. as
	// their real codes instead of the truncated nibble.
	for _, rr := range msg.Additionals {
		h := ParseEDNS0Header(rr)
		if h == nil {
			continue
		}
		// Header.Flags.RCODE is a uint8: extended codes whose upper byte
		// exceeds 0x0F cannot be represented, so only combine when the full
		// code fits.
		if h.ExtendedRCODE != 0 && h.ExtendedRCODE <= 0x0F {
			msg.Header.Flags.RCODE |= h.ExtendedRCODE << 4
		}
		break
	}

	return msg, nil
}

// String returns a human-readable representation of the message (like dig output).
func (m *Message) String() string {
	if m == nil {
		return "<nil message>"
	}
	result := m.Header.String() + "\n"

	// Questions
	if len(m.Questions) > 0 {
		result += "\n;; QUESTION SECTION:\n"
		for _, q := range m.Questions {
			result += q.String() + "\n"
		}
	}

	// Answers
	if len(m.Answers) > 0 {
		result += "\n;; ANSWER SECTION:\n"
		for _, rr := range m.Answers {
			result += rr.String() + "\n"
		}
	}

	// Authorities
	if len(m.Authorities) > 0 {
		result += "\n;; AUTHORITY SECTION:\n"
		for _, rr := range m.Authorities {
			result += rr.String() + "\n"
		}
	}

	// Additionals
	if len(m.Additionals) > 0 {
		result += "\n;; ADDITIONAL SECTION:\n"
		for _, rr := range m.Additionals {
			result += rr.String() + "\n"
		}
	}

	return result
}

// Copy creates a deep copy of the message.
func (m *Message) Copy() *Message {
	if m == nil {
		return nil
	}
	msg := &Message{
		Header: *m.Header.Copy(),
	}
	if len(m.RawBody) > 0 {
		msg.RawBody = append([]byte(nil), m.RawBody...)
	}
	if len(m.TSIGSignedWire) > 0 {
		msg.TSIGSignedWire = append([]byte(nil), m.TSIGSignedWire...)
	}

	for _, q := range m.Questions {
		if q != nil {
			msg.Questions = append(msg.Questions, q.Copy())
		}
	}
	for _, rr := range m.Answers {
		if rr != nil {
			msg.Answers = append(msg.Answers, rr.Copy())
		}
	}
	for _, rr := range m.Authorities {
		if rr != nil {
			msg.Authorities = append(msg.Authorities, rr.Copy())
		}
	}
	for _, rr := range m.Additionals {
		if rr != nil {
			msg.Additionals = append(msg.Additionals, rr.Copy())
		}
	}

	// A copy omits nil entries. Keep the corresponding counts in sync.
	if len(msg.Questions) != len(m.Questions) {
		msg.Header.QDCount = uint16(len(msg.Questions))
	}
	if len(msg.Answers) != len(m.Answers) {
		msg.Header.ANCount = uint16(len(msg.Answers))
	}
	if len(msg.Authorities) != len(m.Authorities) {
		msg.Header.NSCount = uint16(len(msg.Authorities))
	}
	if len(msg.Additionals) != len(m.Additionals) {
		msg.Header.ARCount = uint16(len(msg.Additionals))
	}
	return msg
}

// Clear removes all sections but keeps the header.
func (m *Message) Clear() {
	if m == nil {
		return
	}
	m.Questions = m.Questions[:0]
	m.Answers = m.Answers[:0]
	m.Authorities = m.Authorities[:0]
	m.Additionals = m.Additionals[:0]
	m.RawBody = nil
	m.Header.ClearCounts()
}

// Truncate truncates the message to fit within the given size limit.
//
// Per RFC 2181 §9 the TC bit means that *required* data was omitted, so it
// is set only when records are removed from the Answer or Authority
// sections (or the message still does not fit after removing everything).
// Dropping Additional-section records (glue, ...) alone does not set TC.
// Removal is always on whole-record boundaries.
//
// The OPT pseudo-record is exempt from Additional-section trimming: RFC 6891
// §7 requires it to survive into a truncated response, because it is what
// tells the requestor that this server speaks EDNS at all (and it carries the
// DNS Cookie). Dropping it made a TC=1 response look like a non-EDNS server,
// which pushes conforming resolvers into an EDNS downgrade on the TCP retry.
// It is released only as the last resort, if the message still does not fit
// once every other record is gone.
func (m *Message) Truncate(maxSize int) {
	if m == nil {
		return
	}
	currentLength := m.WireLength()
	if currentLength <= maxSize {
		return
	}

	// Set the OPT record aside so the Additional-section trim below cannot
	// consume it, then put it back at the end of the section (its
	// conventional position).
	var opt *ResourceRecord
	kept := m.Additionals[:0]
	for _, rr := range m.Additionals {
		if opt == nil && rr != nil && rr.Type == TypeOPT {
			opt = rr
			continue
		}
		kept = append(kept, rr)
	}
	m.Additionals = kept

	// Measure with the packed (compressed) size the transports compare
	// against, not the uncompressed WireLength (F102): ends[k] is the packed
	// length of the header, questions and the first k records in section
	// order. Records are only ever removed from the end of that order, and
	// compression pointers only point backwards, so every intermediate
	// message packs to exactly such a prefix. The OPT record (root owner,
	// no names in RDATA) is counted at its uncompressed length.
	ends := m.truncationPrefixLengths()
	optLen := 0
	if opt != nil {
		optLen = opt.WireLength()
	}
	nAdditionals := len(m.Additionals)
	size := func() int {
		return ends[len(m.Answers)+len(m.Authorities)+nAdditionals] + optLen
	}
	currentLength = size()

	// Try removing additional records first. These are optional data, so
	// dropping them does not set the TC bit (RFC 2181 §9).
	for nAdditionals > 0 && currentLength > maxSize {
		nAdditionals--
		m.Additionals = m.Additionals[:nAdditionals]
		currentLength = size()
	}
	if opt != nil {
		m.Additionals = append(m.Additionals, opt)
	}
	m.Header.ARCount = uint16(len(m.Additionals))

	if currentLength <= maxSize {
		return
	}

	truncated := false

	// Try removing authority records.
	for len(m.Authorities) > 0 && currentLength > maxSize {
		m.Authorities = m.Authorities[:len(m.Authorities)-1]
		currentLength = size()
		truncated = true
	}
	m.Header.NSCount = uint16(len(m.Authorities))

	if currentLength <= maxSize {
		if truncated {
			m.Header.SetTruncated(true)
		}
		return
	}

	// Try removing answer records.
	for len(m.Answers) > 0 && currentLength > maxSize {
		m.Answers = m.Answers[:len(m.Answers)-1]
		currentLength = size()
		truncated = true
	}
	m.Header.ANCount = uint16(len(m.Answers))

	// If required records were removed or we still do not fit, set TC bit.
	if truncated || currentLength > maxSize {
		m.Header.SetTruncated(true)
	}

	// Last resort: every answer and authority record is gone and the message
	// still overflows, so the OPT record has to go too. Keeping it would
	// leave a packet that cannot be sent at all, which serves the requestor
	// worse than an EDNS-less truncated response.
	if currentLength > maxSize && opt != nil {
		for i, rr := range m.Additionals {
			if rr == opt {
				m.Additionals = append(m.Additionals[:i], m.Additionals[i+1:]...)
				break
			}
		}
		m.Header.ARCount = uint16(len(m.Additionals))
	}
}

// truncationPrefixLengths returns, for k = 0..len(Answers)+len(Authorities)+
// len(Additionals), the packed length of the header, the questions and the
// first k records in section order, using the same name compression as Pack.
// If the message cannot be packed (nil sections etc.) it falls back to the
// cumulative uncompressed WireLength, which is an upper bound.
func (m *Message) truncationPrefixLengths() []int {
	total := len(m.Answers) + len(m.Authorities) + len(m.Additionals)
	ends := make([]int, 0, total+1)
	if packed, ok := m.packedPrefixLengths(ends); ok {
		return packed
	}
	length := HeaderLen
	for _, q := range m.Questions {
		length += q.WireLength()
	}
	ends = append(ends[:0], length)
	for _, section := range [][]*ResourceRecord{m.Answers, m.Authorities, m.Additionals} {
		for _, rr := range section {
			length += rr.WireLength()
			ends = append(ends, length)
		}
	}
	return ends
}

func (m *Message) packedPrefixLengths(ends []int) ([]int, bool) {
	buf := make([]byte, m.WireLength())
	compression := compressionPool.Get().(map[string]int)
	defer func() {
		clear(compression)
		compressionPool.Put(compression)
	}()
	offset := HeaderLen
	for _, q := range m.Questions {
		n, err := q.Pack(buf, offset, compression)
		if err != nil {
			return nil, false
		}
		offset += n
	}
	ends = append(ends, offset)
	for _, section := range [][]*ResourceRecord{m.Answers, m.Authorities, m.Additionals} {
		for _, rr := range section {
			n, err := rr.Pack(buf, offset, compression)
			if err != nil {
				return nil, false
			}
			offset += n
			ends = append(ends, offset)
		}
	}
	return ends, true
}
