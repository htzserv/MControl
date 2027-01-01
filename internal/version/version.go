package version

import (
	"strconv"
	"strings"
)

// Current is the running MControl version. Kept as a var so release builds can also
// inject it via -ldflags "-X github.com/htzserv/MControl/internal/version.Current=...".
var Current = "1.2.4.2"

// IsBeta returns true when the 4th version segment is greater than 0 (e.g. "1.0.4.1").
// Stable releases use 3 segments (e.g. "1.0.4") or a 0 fourth segment ("1.0.4.0").
func IsBeta(v string) bool {
	return parse(v)[3] > 0
}

// Compare compares two 4-segment version strings (e.g. "1.4.0.0" vs "1.4.0.1").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func Compare(a, b string) int {
	pa := parse(a)
	pb := parse(b)
	for i := 0; i < 4; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parse(v string) [4]int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v"))
	parts := strings.Split(v, ".")
	var out [4]int
	for i := 0; i < 4 && i < len(parts); i++ {
		numStr := parts[i]
		if idx := strings.IndexAny(numStr, "-+"); idx >= 0 {
			numStr = numStr[:idx]
		}
		n, _ := strconv.Atoi(numStr)
		out[i] = n
	}
	return out
}
