package rpz

import "testing"

// RFC 1035 section 5.1 defines a domain name without a trailing dot as
// relative to the current origin, including the name supplied to $ORIGIN.
func TestRPZRelativeOriginDirectiveUsesCurrentOrigin_F898(t *testing.T) {
	e := loadRPZText(t, "$ORIGIN rpz.example.\n"+
		"@ 300 IN SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n"+
		"$ORIGIN example.net.rpz.example.\n"+
		"control CNAME .\n"+
		"$ORIGIN nested\n"+
		"bad CNAME .\n")

	if r := e.QNAMEPolicy("control.example.net."); r == nil || r.Action != ActionNXDOMAIN {
		t.Fatalf("control absolute $ORIGIN: got %#v, want NXDOMAIN", r)
	}
	t.Log("CONTROL OK: an absolute $ORIGIN below the RPZ apex is applied")

	r := e.QNAMEPolicy("bad.nested.example.net.")
	if r == nil || r.Action != ActionNXDOMAIN {
		t.Log("EXPECTED: relative $ORIGIN nested expands below example.net.rpz.example.")
		t.Logf("ACTUAL: bad.nested.example.net. policy = %#v; bad. policy = %#v", r, e.QNAMEPolicy("bad."))
		t.Fatal("PROBLEM CONFIRMED: relative $ORIGIN replaced rather than extended the current origin")
	}
	t.Log("PROBLEM NOT REPRODUCED: relative $ORIGIN used the current origin")
}

func TestRPZChainedRelativeOriginDirectives_F898(t *testing.T) {
	e := loadRPZText(t, "$ORIGIN rpz.example.\n"+
		"@ IN SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n"+
		"$ORIGIN example.net\n"+
		"$ORIGIN deep\n"+
		"blocked CNAME .\n")
	if r := e.QNAMEPolicy("blocked.deep.example.net."); r == nil || r.Action != ActionNXDOMAIN {
		t.Fatalf("chained relative $ORIGIN directives: got %#v, want NXDOMAIN", r)
	}
}

// RFC 1035 section 5.1 applies the current origin to every relative domain
// name in a master file, including a CNAME target in RDATA.
func TestRPZRelativeCNAMETargetUsesCurrentOrigin_F908(t *testing.T) {
	e := loadRPZText(t, "$ORIGIN rpz.example.\n"+
		"@ IN SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n"+
		"absolute.example CNAME sink.example.net.\n"+
		"relative.example CNAME sink\n"+
		"self.example CNAME self.example\n"+
		"$ORIGIN sub.rpz.example.\n"+
		"nested CNAME garden\n")

	control := e.QNAMEPolicy("absolute.example.")
	if control == nil || control.Action != ActionCNAME || control.OverrideData != "sink.example.net" {
		t.Fatalf("absolute CNAME control: got %#v, want sink.example.net", control)
	}
	t.Log("CONTROL OK: an absolute CNAME target remains absolute")

	rule := e.QNAMEPolicy("relative.example.")
	if rule == nil || rule.Action != ActionCNAME {
		t.Fatalf("relative CNAME rule: got %#v, want CNAME action", rule)
	}
	if rule.OverrideData != "sink.rpz.example" {
		t.Log("EXPECTED: relative CNAME target sink expands to sink.rpz.example")
		t.Logf("ACTUAL: relative CNAME target = %q", rule.OverrideData)
		t.Fatal("PROBLEM CONFIRMED: RPZ loader discarded the current origin for relative CNAME RDATA")
	}
	t.Log("PROBLEM NOT REPRODUCED: relative CNAME target used the current origin")

	nested := e.QNAMEPolicy("nested.sub.")
	if nested == nil || nested.Action != ActionCNAME || nested.OverrideData != "garden.sub.rpz.example" {
		t.Fatalf("sub-origin CNAME target: got %#v, want garden.sub.rpz.example", nested)
	}
	self := e.QNAMEPolicy("self.example.")
	if self == nil || self.Action != ActionPassThrough {
		t.Fatalf("relative legacy self-CNAME: got %#v, want PASSTHRU", self)
	}
}
