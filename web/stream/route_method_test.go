package stream

import "testing"

// A route's method is a token (RFC 9110 §9.1): another would reach the Allow
// of a 405 as it stands, where "GET,POST" reads as two methods.
func TestARouteMethodIsAToken(t *testing.T) {
	for method, ok := range map[string]bool{
		"GET": true, "M-SEARCH": true,
		"": false, "GET POST": false, "GET,POST": false, "GET\r\nX: y": false, "GÉT": false,
	} {
		if _, err := compile([]Route{{Method: method, Pattern: "/x"}}); (err == nil) != ok {
			t.Errorf("method %q: compile returned %v, want it accepted: %v", method, err, ok)
		}
	}
}
