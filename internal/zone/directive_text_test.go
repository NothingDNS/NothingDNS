package zone

import (
	"strings"
	"testing"
)

func TestDirectiveText(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{`$GENERATE 1-1 t$ TXT "\$"`, `"$"`},
		{`$GENERATE 26-26 t$ TXT "${0,3,n}"`, `"a.1"`},
		{`t TXT \065`, `"A"`},
		{`t TXT a\ b`, `"a b"`},
		{`t TXT (a)b`, `"a" "b"`},
	} {
		z, err := ParseFile("example", strings.NewReader("$ORIGIN example.\n"+tc.line+"\n"))
		if err != nil {
			t.Errorf("%s: %v", tc.line, err)
			continue
		}
		if len(z.Records) != 1 {
			t.Errorf("missing record for %s", tc.line)
		}
		for _, recs := range z.Records {
			if got := recs[0].RData; got != tc.want {
				t.Errorf("%s: got %q want %q", tc.line, got, tc.want)
			}
		}
	}
}
