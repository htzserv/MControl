package api

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/htzserv/MControl/internal/db"
)

var safeLegacyName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

func hostMatches(peer string, srv *db.Server) bool {
	norm := func(s string) string {
		v := strings.ToLower(strings.Trim(strings.TrimSpace(s), "[]"))
		if i := strings.Index(v, "%"); i > 0 {
			v = v[:i]
		}
		return strings.TrimPrefix(v, "::ffff:")
	}
	p := norm(peer)
	if p == "" {
		return false
	}
	return p == norm(srv.Host) || p == norm(srv.IPv4) || p == norm(srv.IPv6)
}

func parseKV(content string) map[string]string {
	m := map[string]string{}
	for _, ln := range strings.Split(strings.ReplaceAll(content, "\r", ""), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		i := strings.Index(ln, "=")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(ln[:i])
		v := strings.TrimSpace(ln[i+1:])
		v = strings.Trim(v, `"'`)
		m[k] = v
	}
	return m
}
