package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func defaultPolicy(t *testing.T) amsPolicy {
	t.Helper()
	p, err := newAMSPolicy(defaultAMSHeaders, defaultAMSCanon)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A bad list or canonicalization stops the start; a good one is read as
// written, the names kept as given.
func TestAMSPolicyFromTheEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name, list, canon string
		want              []string
		c                 string
		bad               string
	}{
		{name: "defaults", list: defaultAMSHeaders, canon: defaultAMSCanon, want: strings.Split(defaultAMSHeaders, ","), c: "relaxed/relaxed"},
		{name: "narrower, simple", list: " from , Subject", canon: "Simple/Relaxed", want: []string{"from", "Subject"}, c: "simple/relaxed"},
		{name: "no From", list: "Subject,Date", canon: defaultAMSCanon, bad: "From is required"},
		{name: "an ARC field", list: "From,ARC-Seal", canon: defaultAMSCanon, bad: "ARC field"},
		{name: "twice", list: "From,Subject,subject", canon: defaultAMSCanon, bad: "listed twice"},
		{name: "empty entry", list: "From,,Subject", canon: defaultAMSCanon, bad: "not a header field name"},
		{name: "a colon", list: "From,X:Y", canon: defaultAMSCanon, bad: "not a header field name"},
		{name: "empty list", list: "", canon: defaultAMSCanon, bad: "not a header field name"},
		{name: "header only", list: defaultAMSHeaders, canon: "relaxed", bad: "AMS_CANONICALIZATION"},
		{name: "unknown", list: defaultAMSHeaders, canon: "relaxed/loose", bad: "AMS_CANONICALIZATION"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := newAMSPolicy(tc.list, tc.canon)
			if tc.bad != "" {
				if err == nil || !strings.Contains(err.Error(), tc.bad) {
					t.Fatalf("err %v, want one with %q", err, tc.bad)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(p.headers, ",") != strings.Join(tc.want, ",") || p.c() != tc.c {
				t.Errorf("headers %v c=%s, want %v c=%s", p.headers, p.c(), tc.want, tc.c)
			}
		})
	}
}

// The environment reaches the config, and a bad value fails loadConfig.
func TestLoadConfigReadsTheAMSPolicy(t *testing.T) {
	for k, v := range map[string]string{"SEAL_DOMAIN": "fwd.example", "AUTHSERV_ID": "mx.example", "DB_DSN": "x", "KEY_DECRYPT": "none",
		"DNS_FAILURE_STORE": "", "AMS_HEADERS": "From,Subject", "AMS_CANONICALIZATION": "simple/simple", "LOOKUP_TIMEOUT_SECONDS": "3"} {
		t.Setenv(k, v)
	}
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.ams.headers, ",") != "From,Subject" || c.ams.c() != "simple/simple" || c.lookupTimeout.Seconds() != 3 {
		t.Errorf("headers %v c=%s lookup %s", c.ams.headers, c.ams.c(), c.lookupTimeout)
	}
	for k, v := range map[string]string{"AMS_HEADERS": "Subject", "AMS_CANONICALIZATION": "relaxed", "LOOKUP_TIMEOUT_SECONDS": "0"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), k) {
				t.Errorf("%s=%q: err %v", k, v, err)
			}
		})
	}
}

// A seal signs the fields and in the canonicalization the policy names,
// and the chain with it validates.
func TestSealFollowsThePolicy(t *testing.T) {
	keys := fixtureKeys(t)
	k := ourKey(t, keys)
	msg := append([]byte("Authentication-Results: mx.fwd.example; spf=pass smtp.mailfrom=alice@example.org; arc=pass\r\n"),
		fixture(t, "two-hops.eml")...)
	amsTag := regexp.MustCompile(`(?s)ARC-Message-Signature: i=3;.*?\r\n(?:[^ \t]|$)`)
	for _, tc := range []struct {
		list, canon string
		h           string
	}{
		{defaultAMSHeaders, "relaxed/relaxed", ""},
		{"From,Subject", "simple/simple", "h=From:From:Subject;"},
		{"Subject,From", "simple/relaxed", "h=Subject:From:From;"},
		{"From,Date", "relaxed/simple", "h=From:From:Date;"},
	} {
		t.Run(tc.canon+" "+tc.list, func(t *testing.T) {
			p, err := newAMSPolicy(tc.list, tc.canon)
			if err != nil {
				t.Fatal(err)
			}
			sealed, cv := sealOnWith(t, msg, k, keys, "mx.fwd.example", p)
			if cv != cvPass {
				t.Fatalf("cv=%s", cv)
			}
			ams := strings.Join(strings.Fields(string(amsTag.Find(sealed))), "")
			if !strings.Contains(ams, "c="+tc.canon+";") || (tc.h != "" && !strings.Contains(ams, tc.h)) {
				t.Errorf("AMS %s, want c=%s and %s", ams, tc.canon, tc.h)
			}
			if got, why := validateMessage(t, sealed, keys); got != cvPass {
				t.Errorf("the chain with our seal: cv=%s (%s)", got, why)
			}
		})
	}
}

// The chart's list, canonicalization and lookup deadline are the code's
// defaults and reach the container.
func TestChartAMSPolicyMatchesTheCode(t *testing.T) {
	raw, err := os.ReadFile("../../helm/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?m)^amsHeaders:\n((?:  - .+\n)+)`).FindSubmatch(raw)
	if block == nil {
		t.Fatal("no amsHeaders list in values.yaml")
	}
	var list []string
	for _, l := range strings.Split(strings.TrimSpace(string(block[1])), "\n") {
		list = append(list, strings.TrimPrefix(strings.TrimSpace(l), "- "))
	}
	if strings.Join(list, ",") != defaultAMSHeaders {
		t.Errorf("amsHeaders in values.yaml: %v, the code: %s", list, defaultAMSHeaders)
	}
	values := valuesScalars(t, "../../helm/values.yaml")
	if values["amsCanonicalization"] != defaultAMSCanon {
		t.Errorf("amsCanonicalization = %q, the code %q", values["amsCanonicalization"], defaultAMSCanon)
	}
	if values["lookupTimeoutSeconds"] != "10" || defaultLookupTimeout != 10 {
		t.Errorf("lookupTimeoutSeconds = %q, the code %d", values["lookupTimeoutSeconds"], defaultLookupTimeout)
	}
	tmpl, err := os.ReadFile("../../helm/templates/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"- name: AMS_HEADERS\n              value: {{ join \",\" .Values.amsHeaders | quote }}",
		"- name: AMS_CANONICALIZATION\n              value: {{ .Values.amsCanonicalization | quote }}",
		"- name: LOOKUP_TIMEOUT_SECONDS\n              value: {{ .Values.lookupTimeoutSeconds | quote }}",
	} {
		if !bytes.Contains(tmpl, []byte(w)) {
			t.Errorf("deployment.yaml lacks %q", w)
		}
	}
}

// Through the protocol, the body is hashed as the policy says: a body whose
// simple and relaxed forms differ validates under each.
func TestMilterHashesTheBodyAsThePolicySays(t *testing.T) {
	keys := fixtureKeys(t)
	c, _ := sealCache(t, keys)
	msg := ownAR + "From: alice@example.org\r\nTo: x@ext.example\r\nSubject: hi\r\n" + defaultSealOnly + ": <u4@d.example>\r\n\r\n" +
		"two  spaces \t\r\ntrailing \r\n\r\n\r\n"
	for _, canon := range []string{"relaxed/simple", "simple/relaxed", "simple/simple"} {
		t.Run(canon, func(t *testing.T) {
			p, err := newAMSPolicy("From,To,Subject", canon)
			if err != nil {
				t.Fatal(err)
			}
			addr := startMilterWith(t, c, keys, config{sealDomain: "fwd.example", authservID: authserv, ams: p,
				dnsTimeout: 5 * time.Second, milterRead: 5 * time.Second, milterWrite: 5 * time.Second})
			r := send(t, addr, []byte(msg))
			if len(r.inserted) != 3 {
				t.Fatalf("eom %+v, %d fields inserted", r.eom, len(r.inserted))
			}
			if !strings.Contains(relaxedValue(r.inserted[1].HeaderValue), "c="+canon+";") {
				t.Errorf("AMS %q, want c=%s", r.inserted[1].HeaderValue, canon)
			}
			if got, why := validateMessage(t, withInserted(t, []byte(msg), r.inserted), keys); got != cvPass {
				t.Errorf("cv=%s (%s)", got, why)
			}
		})
	}
}
