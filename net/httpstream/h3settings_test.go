package httpstream

import "fmt"

// parseH3Settings reads a SETTINGS frame's payload into pairs, for the tests
// that read what the server sends: every identifier, known or not, through
// the walk the server reads a client's SETTINGS by. A repeated identifier is
// refused.
func parseH3Settings(payload []byte) (map[uint64]uint64, error) {
	out := map[uint64]uint64{}
	err := walkH3Settings(payload, func(id, v uint64) error {
		if _, seen := out[id]; seen {
			return fmt.Errorf("%w: setting %#x appears twice", ErrH3Protocol, id)
		}
		out[id] = v
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
