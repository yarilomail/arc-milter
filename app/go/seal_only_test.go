package main

import (
	"net"
	"testing"
	"time"

	"github.com/0kaba0hub/go-milter"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// With SEAL_ONLY_WITH_HEADER set, only a message carrying that field gets a
// seal: a redirect does, a vacation reply the stand wrote itself does not,
// and no key is read for it. The name is compared without case.
func TestOnlyAForwardedMessageIsSealed(t *testing.T) {
	keys := fixtureKeys(t)
	c, tb := sealCache(t, keys)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{sealDomain: "fwd.example", authservID: authserv, sealOnly: defaultSealOnly, ams: defaultPolicy(t),
		dnsTimeout: 5 * time.Second, milterRead: 5 * time.Second, milterWrite: 5 * time.Second}
	srv := newMilterServer(cfg, c, keys)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := ln.Addr().String()

	for _, tc := range []struct {
		name, msg string
		sealed    bool
	}{
		{"redirect", ownAR + "X-Sieve: yarilo\r\nX-Sieve-Redirected-From: u4@example.org\r\nFrom: a@example.org\r\nSubject: s\r\n\r\nbody\r\n", true},
		{"redirect, field in other case", ownAR + "x-sieve-redirected-from: u4@example.org\r\nFrom: a@example.org\r\nSubject: s\r\n\r\nbody\r\n", true},
		{"vacation reply", ownAR + "X-Sieve: yarilo\r\nFrom: u2@example.org\r\nAuto-Submitted: auto-replied (vacation)\r\nSubject: s\r\n\r\nbody\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := testutil.ToFloat64(sealResults.WithLabelValues("not_forwarded"))
			queries := tb.count()
			r := send(t, addr, []byte(tc.msg))
			if got := r.eoh.Code == milter.ActContinue && len(r.inserted) == 3; got != tc.sealed {
				t.Fatalf("sealed = %v (end of headers %c, %d fields inserted), want %v", got, r.eoh.Code, len(r.inserted), tc.sealed)
			}
			moved := testutil.ToFloat64(sealResults.WithLabelValues("not_forwarded")) - before
			if tc.sealed && moved != 0 || !tc.sealed && moved != 1 {
				t.Errorf("not_forwarded moved by %v", moved)
			}
			if !tc.sealed && tb.count() != queries {
				t.Error("a key was read for a message that is not sealed")
			}
		})
	}
}

// A field name SEAL_ONLY_WITH_HEADER cannot hold stops the load; empty seals
// every message.
func TestSealOnlyWithHeaderIsAFieldName(t *testing.T) {
	for _, tc := range []struct {
		v  string
		ok bool
	}{{"X-Sieve-Redirected-From", true}, {"", true}, {"Bad Name", false}, {"X:Y", false}} {
		t.Setenv("SEAL_ONLY_WITH_HEADER", tc.v)
		t.Setenv("SEAL_DOMAIN", "fwd.example")
		t.Setenv("AUTHSERV_ID", authserv)
		t.Setenv("DB_DSN", "x")
		t.Setenv("KEY_DECRYPT", "none")
		c, err := loadConfig()
		if (err == nil) != tc.ok {
			t.Errorf("%q: err = %v, want ok %v", tc.v, err, tc.ok)
		}
		if err == nil && c.sealOnly != tc.v {
			t.Errorf("%q: sealOnly = %q", tc.v, c.sealOnly)
		}
	}
}
