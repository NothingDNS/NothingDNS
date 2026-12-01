package rpz

import "testing"

// RFC 1035 section 5.1 applies the current origin to domain-name fields in
// master-file RDATA, not only to record owners and CNAME targets.
func TestRPZRelativeLocalDataNamesUseCurrentOrigin_F909(t *testing.T) {
	e := loadRPZText(t, "$ORIGIN rpz.example.\n"+
		"@ IN SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n"+
		"absolute.example PTR host.example.net.\n"+
		"ptr.example PTR host\n"+
		"mx.example MX 10 mail\n"+
		"srv.example SRV 0 5 443 service\n")

	control := e.QNAMEPolicy("absolute.example.")
	if control == nil || control.RRType != "PTR" || control.OverrideData != "host.example.net." {
		t.Fatalf("absolute PTR control: got %#v, want host.example.net.", control)
	}
	t.Log("CONTROL OK: an absolute Local Data name remains absolute")

	tests := []struct {
		qname string
		want  string
	}{
		{"ptr.example.", "host.rpz.example"},
		{"mx.example.", "10 mail.rpz.example"},
		{"srv.example.", "0 5 443 service.rpz.example"},
	}
	for _, test := range tests {
		rule := e.QNAMEPolicy(test.qname)
		if rule == nil || rule.OverrideData != test.want {
			t.Errorf("EXPECTED: %s => %s", test.qname, test.want)
			t.Errorf("ACTUAL: %s => %#v", test.qname, rule)
		}
	}
	if t.Failed() {
		t.Fatal("PROBLEM CONFIRMED: RPZ Local Data domain names discarded the current origin")
	}
	t.Log("PROBLEM NOT REPRODUCED: RPZ Local Data names used the current origin")
}
