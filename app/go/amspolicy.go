package main

import (
	"fmt"
	"strings"
)

const (
	// defaultAMSHeaders are the fields the AMS signs when present.
	defaultAMSHeaders = "From,Reply-To,Subject,Date,To,Cc,Message-ID,In-Reply-To,References,MIME-Version," +
		"Content-Type,Content-Transfer-Encoding,List-Id,List-Unsubscribe,List-Unsubscribe-Post,DKIM-Signature"
	defaultAMSCanon = "relaxed/relaxed"
)

// amsPolicy is how a new AMS signs: AMS_HEADERS and AMS_CANONICALIZATION.
type amsPolicy struct {
	headers            []string
	hRelaxed, bRelaxed bool
}

// newAMSPolicy reads a comma-separated field list and header/body
// canonicalization. From must be listed (RFC 6376 5.4); no ARC field may be,
// the AS alone covers them (RFC 8617 4.1.2).
func newAMSPolicy(list, canon string) (amsPolicy, error) {
	var p amsPolicy
	seen := map[string]bool{}
	for _, n := range strings.Split(list, ",") {
		n = strings.TrimSpace(n)
		k := strings.ToLower(n)
		switch {
		case !headerName.MatchString(n):
			return p, fmt.Errorf("config: AMS_HEADERS %q: %q is not a header field name", list, n)
		case strings.HasPrefix(k, "arc-"):
			return p, fmt.Errorf("config: AMS_HEADERS %q: %s is an ARC field, which the AMS never signs", list, n)
		case seen[k]:
			return p, fmt.Errorf("config: AMS_HEADERS %q: %s listed twice", list, n)
		}
		seen[k] = true
		p.headers = append(p.headers, n)
	}
	if !seen["from"] {
		return p, fmt.Errorf("config: AMS_HEADERS %q: From is required", list)
	}
	h, b, ok := strings.Cut(strings.ToLower(strings.TrimSpace(canon)), "/")
	if !ok || !isCanon(h) || !isCanon(b) {
		return p, fmt.Errorf("config: AMS_CANONICALIZATION %q: header/body, each simple or relaxed", canon)
	}
	p.hRelaxed, p.bRelaxed = h == "relaxed", b == "relaxed"
	return p, nil
}

func isCanon(v string) bool { return v == "simple" || v == "relaxed" }

// c is the AMS c= tag.
func (p amsPolicy) c() string {
	name := map[bool]string{true: "relaxed", false: "simple"}
	return name[p.hRelaxed] + "/" + name[p.bRelaxed]
}
