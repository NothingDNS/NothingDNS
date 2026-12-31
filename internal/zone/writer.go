package zone

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

// WriteZone serializes a Zone to BIND format string.
func WriteZone(z *Zone) (string, error) {
	if z == nil {
		return "", fmt.Errorf("nil zone")
	}

	z.RLock()
	defer z.RUnlock()

	var b strings.Builder

	// $ORIGIN
	b.WriteString("$ORIGIN ")
	b.WriteString(z.Origin)
	b.WriteString("\n")

	// $TTL
	if z.DefaultTTL > 0 {
		b.WriteString(fmt.Sprintf("$TTL %d\n", z.DefaultTTL))
	}
	b.WriteString("\n")

	// SOA record
	if z.SOA != nil {
		class := "IN"
		ttl := z.SOA.TTL
		if ttl == 0 {
			ttl = z.DefaultTTL
		}
		// Parsed records retain explicit zero TTLs; the SOA-only fallback above
		// remains for programmatically constructed zones without an apex record.
		for _, rec := range z.Records[z.Origin] {
			if strings.EqualFold(rec.Type, "SOA") {
				ttl = rec.TTL
				if isClass(rec.Class) {
					class = rec.Class
				}
				break
			}
		}
		b.WriteString(fmt.Sprintf("@\t%d\t%s\tSOA\t%s %s (\n", ttl, class, z.SOA.MName, z.SOA.RName))
		b.WriteString(fmt.Sprintf("\t\t%d\t; serial\n", z.SOA.Serial))
		b.WriteString(fmt.Sprintf("\t\t%d\t; refresh\n", z.SOA.Refresh))
		b.WriteString(fmt.Sprintf("\t\t%d\t; retry\n", z.SOA.Retry))
		b.WriteString(fmt.Sprintf("\t\t%d\t; expire\n", z.SOA.Expire))
		b.WriteString(fmt.Sprintf("\t\t%d\t; minimum\n", z.SOA.Minimum))
		b.WriteString("\t)\n\n")
	}

	// NS records at apex. Records is the source of truth: records added or
	// removed through the API never touch z.NS, and zones loaded from the KV
	// store have no z.NS at all, so exporting from z.NS dropped every NS.
	apexNS := 0
	for _, r := range z.Records[z.Origin] {
		if strings.ToUpper(r.Type) != "NS" {
			continue
		}
		// TTL is written verbatim: Records holds parsed records, and the
		// parser assigns DefaultTTL itself when a line carried no TTL field,
		// so a stored 0 is an explicit "do not cache" (RFC 2181 §8) — see
		// parseRecordOwned. Substituting DefaultTTL here silently changed
		// every exported, persisted and cluster-snapshotted zone.
		class := r.Class
		if !isClass(class) {
			class = "IN"
		}
		b.WriteString(fmt.Sprintf("@\t%d\t%s\tNS\t%s\n", r.TTL, class, stripZoneControlChars(r.RData)))
		apexNS++
	}
	if apexNS == 0 {
		for _, ns := range z.NS {
			if ns.Name != "" && !strings.EqualFold(canonicalize(ns.Name), canonicalize(z.Origin)) {
				continue
			}
			ttl := ns.TTL
			if ttl == 0 {
				ttl = z.DefaultTTL
			}
			b.WriteString(fmt.Sprintf("@\t%d\tIN\tNS\t%s\n", ttl, ns.NSDName))
			apexNS++
		}
	}
	if apexNS > 0 {
		b.WriteString("\n")
	}

	// Collect all record names and sort for deterministic output
	names := make([]string, 0, len(z.Records))
	for name := range z.Records {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		records := z.Records[name]
		for _, r := range records {
			// Skip SOA and NS at apex — already written above
			if name == z.Origin && (strings.ToUpper(r.Type) == "SOA" || strings.ToUpper(r.Type) == "NS") {
				continue
			}

			rname := stripZoneControlChars(relativize(r.Name, z.Origin))
			// TTL verbatim — see the apex-NS loop above: a stored 0 is an
			// explicit "do not cache" (RFC 2181 §8), not an absent TTL.
			b.WriteString(fmt.Sprintf("%s\t%d\t%s\t%s\t%s\n",
				rname, r.TTL, r.Class, r.Type, formatRDataForZone(r)))
		}
	}

	return b.String(), nil
}

// ValidateRecordData rejects a record whose owner name or RDATA contains a
// newline, carriage return, or NUL. These characters never appear in a valid
// single-line presentation-format record, and writing them into the text zone
// file (see formatRDataForZone) would inject additional, attacker-controlled
// zone-file lines. Enforced at every untrusted write path (API, DDNS).
//
// An owner that protocol.ParseName refuses (`-foo`, `a..b`, `$x`) is rejected
// as well: such a record is never served, and the parser refuses the zone file
// that holds it, so the server did not start again.
func ValidateRecordData(name, rdata string) error {
	// Zone-file-hostile characters in the name: the owner is written into
	// the zone file unquoted, so a semicolon, whitespace, quote, or
	// parenthesis corrupts the written file — the reload truncates at the
	// semicolon or mis-tokenizes at whitespace. DNS names cannot legally
	// contain them anyway (RFC 1035 §2.3.1).
	const nameHostile = "; \t\"()"
	if i := strings.IndexAny(name, nameHostile+"\n\r\x00"); i >= 0 {
		return fmt.Errorf("record name contains a character that breaks the zone-file format (semicolon, space, quote, or parenthesis)")
	}
	if name != "" && name != "@" {
		parsed, err := protocol.ParseName(name)
		if err != nil {
			return fmt.Errorf("invalid record name %q: %w", name, err)
		}
		parsed.Release()
	}
	if i := strings.IndexAny(rdata, "\n\r\x00"); i >= 0 {
		return fmt.Errorf("record data contains a control character (\\n/\\r/NUL) that could inject a zone-file line")
	}
	return nil
}

// ValidateRecordOwner checks a new record's owner name, relative to origin or
// absolute, as ValidateRecordData does.
func ValidateRecordOwner(name, origin string) error {
	return ValidateRecordData(qualifyName(name, normalizeZoneName(origin)), "")
}

// stripZoneControlChars is a defense-in-depth safety net at the serialization
// boundary: even if a record with control characters somehow reaches the
// writer, it can never corrupt the zone file or inject a line.
func stripZoneControlChars(s string) string {
	if !strings.ContainsAny(s, "\n\r\x00") {
		return s
	}
	return strings.NewReplacer("\n", "", "\r", "", "\x00", "").Replace(s)
}

// formatRDataForZone returns the RDATA text to write for r. Records from the
// API or an UPDATE hold text that never went through the zone-file parser,
// which reads some of it differently (`;` and parentheses outside quotes,
// partly quoted TXT), so text with such characters is read back and, if the
// record would change, replaced by its canonical form.
func formatRDataForZone(r Record) string {
	text := plainRDataForZone(r)
	if plainlyQuoted(r) {
		return text
	}
	served := protocol.ParseRDataText(r.Type, r.RData)
	if served == nil || readsBackAs(served, r.Type, text) {
		return text
	}
	if canonical := stripZoneControlChars(served.String()); readsBackAs(served, r.Type, canonical) {
		return canonical
	}
	wire := make([]byte, served.Len())
	n, err := served.Pack(wire, 0)
	if err != nil {
		return text
	}
	return fmt.Sprintf("\\# %d %X", n, wire[:n]) // RFC 3597 §5
}

// plainlyQuoted reports, without parsing, that the RDATA text of r means the
// same in a zone file: every `;`, parenthesis, backslash and repeated space is inside quotes,
// and the quotes enclose whole fields. All text from a zone file is like that,
// so writing a large zone does not parse its records again.
func plainlyQuoted(r Record) bool {
	s := r.RData
	if strings.TrimSpace(s) != s {
		return false
	}
	special := strings.ContainsAny(s, ";()\"\\")
	switch strings.ToUpper(r.Type) {
	case "TXT", "SPF", "DKIM":
		return !special || isQuotedCharacterStrings(s) // anything else is quoted as one string
	}
	if !special && !strings.Contains(s, "  ") && !strings.Contains(s, "\t") {
		return true
	}
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			// An opening quote follows a space, a closing one precedes it.
			if next := i + 1; inQuotes && next < len(s) && s[next] != ' ' && s[next] != '\t' {
				return false
			}
			if !inQuotes && i > 0 && s[i-1] != ' ' && s[i-1] != '\t' {
				return false
			}
			inQuotes = !inQuotes
		case c == '\\' && inQuotes:
			i++
		case !inQuotes && (c == ';' || c == '(' || c == ')' || c == '\\' || c == '\t' || c == ' ' && s[i+1] == ' '):
			return false
		}
	}
	return !inQuotes
}

// readsBackAs reports whether a zone file with text as the RDATA of a record
// of type rtype gives want.
func readsBackAs(want protocol.RData, rtype, text string) bool {
	z, err := ParseFile("record", strings.NewReader("$ORIGIN validate.invalid.\n@ 0 IN "+rtype+" "+text+"\n"))
	if err != nil {
		return false
	}
	recs := z.Records["validate.invalid."]
	if len(recs) != 1 {
		return false
	}
	return sameWireData(want, protocol.ParseRDataText(rtype, recs[0].RData))
}

func plainRDataForZone(r Record) string {
	switch strings.ToUpper(r.Type) {
	case "TXT", "SPF", "DKIM":
		data := stripZoneControlChars(r.RData)
		// Records added through the API are already in presentation form
		// ("v=spf1 mx -all"); quoting them again wrote literal quotes into
		// the value. The zone-file parser stores raw text, which is quoted.
		if strings.HasPrefix(strings.TrimSpace(data), "\\#") && protocol.ParseRDataText(r.Type, data) != nil {
			return data
		}
		if isQuotedCharacterStrings(data) {
			return data
		}
		return quoteZoneCharacterString(data)
	default:
		return stripZoneControlChars(r.RData)
	}
}

// isQuotedCharacterStrings reports whether s is one or more complete quoted
// character-strings separated by whitespace, e.g. `"a" "b\"c"`.
func isQuotedCharacterStrings(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for s != "" {
		if s[0] != '"' {
			return false
		}
		i := 1
		for ; i < len(s); i++ {
			if s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				break
			}
		}
		if i >= len(s) {
			return false // unterminated
		}
		s = s[i+1:]
		trimmed := strings.TrimLeft(s, " \t")
		if trimmed != "" && len(trimmed) == len(s) {
			return false // no separator between strings
		}
		s = trimmed
	}
	return true
}

func quoteZoneCharacterString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case (r == utf8.RuneError && size == 1) || r < 0x20 || r == 0x7f:
			// RFC 1035 §5.1 \DDD: an octet that is not printable text
			// (a raw one would end the line or become U+FFFD).
			fmt.Fprintf(&b, "\\%03d", s[i])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

// relativize converts an absolute name to relative within the zone origin.
func relativize(name, origin string) string {
	if name == origin {
		return "@"
	}
	if strings.HasSuffix(name, "."+origin) {
		return strings.TrimSuffix(name, "."+origin)
	}
	return name
}
