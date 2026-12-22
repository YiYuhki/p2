package model

// MaxReasonChars is the longest review reason (and audit detail) kept, in
// characters: the limit of the portal's input field.
const MaxReasonChars = 300

// TruncateReason cuts s to MaxReasonChars characters. It never splits a
// multi-byte character: PostgreSQL refuses a row with a torn one.
func TruncateReason(s string) string {
	n := 0
	for i := range s {
		if n++; n > MaxReasonChars {
			return s[:i]
		}
	}
	return s
}
