package protocol

import "testing"

func TestSvcParamPresentationFields(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{`1 . mandatory=port,alpn port=443 alpn=h2`, `1 . mandatory=alpn,port alpn="h2" port=443`},
		{`1 . port="443"`, "1 . port=443"},
		{`1 . alpn=h2 no-default-alpn=""`, `1 . alpn="h2" no-default-alpn`},
	} {
		rd := ParseRDataText("HTTPS", tc.text)
		if rd == nil || rd.String() != tc.want {
			t.Errorf("%q: got %v, want %q", tc.text, rd, tc.want)
		}
	}
	if ParseRDataText("SVCB", "1 . mandatory=port,port port=443") != nil {
		t.Error("duplicate mandatory key accepted")
	}
}

func TestCAAVerbatimValue(t *testing.T) {
	rd := ParseRDataText("CAA", "0 issue ca.example;  x=y")
	if got := rd.(*RDataCAA).Value; got != "ca.example;  x=y" {
		t.Errorf("got %q", got)
	}
}
