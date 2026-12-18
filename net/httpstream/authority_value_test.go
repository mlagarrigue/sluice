package httpstream

import "testing"

// RFC 9113 §8.3.1: a request that carries both an :authority and a Host is
// read by its :authority. RFC 9114 §4.3.1 asks only that the two be the same,
// and HTTP/3 follows HTTP/2's choice. The two may differ in ASCII case, and the
// handler reads the one that names the target.
func TestTheAuthorityIsDeliveredRatherThanTheHostBesideIt(t *testing.T) {
	for _, protocol := range []error{ErrH2Protocol, ErrH3Protocol} {
		fields := []Header{
			{Name: []byte(":method"), Value: []byte("GET")},
			{Name: []byte(":scheme"), Value: []byte("https")},
			{Name: []byte(":path"), Value: []byte("/")},
			{Name: []byte(":authority"), Value: []byte("Example.com")},
			{Name: []byte("accept"), Value: []byte("*/*")},
			{Name: []byte("host"), Value: []byte("example.COM")},
		}
		req, _, err := buildRequest(fields, protocol)
		if err != nil {
			t.Fatalf("%v: %v", protocol, err)
		}
		if got := string(req.Get("host")); got != "Example.com" {
			t.Errorf("%v: the handler reads host %q, want the :authority, %q", protocol, got, "Example.com")
		}
		if len(req.Headers) != 2 {
			t.Errorf("%v: %d fields delivered, want accept and host", protocol, len(req.Headers))
		}
	}
}
