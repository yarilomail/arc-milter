package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/0kaba0hub/go-milter"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A message passed on under a SEAL_FOR_LOGINS login is sealed without the
// redirect header, when this ADMD's MX checked it. A bounce the relay wrote
// itself carries no such Authentication-Results and is not; nor is mail from
// another login or from none.
func TestALoginOfOurRelayIsSealedWhenTheMXCheckedIt(t *testing.T) {
	keys := fixtureKeys(t)
	c, tb := sealCache(t, keys)
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{sealDomain: "fwd.example", authservID: authserv, sealOnly: defaultSealOnly,
		sealLogins: map[string]bool{"mx_fwd@fwd.example": true},
		dnsTimeout: 5 * time.Second, milterRead: 5 * time.Second, milterWrite: 5 * time.Second}
	srv := newMilterServer(cfg, c, keys)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	alias := ownAR + "From: tester@ext.example\r\nTo: alias@example.org\r\nSubject: s\r\n\r\nbody\r\n"
	bounce := "From: MAILER-DAEMON@relay.example\r\nTo: tester@ext.example\r\nSubject: Undelivered\r\n\r\nbody\r\n"
	for _, tc := range []struct {
		name, login, msg string
		sealed           bool
	}{
		{"alias under the relay's login", "mx_fwd@fwd.example", alias, true},
		{"the login in another case", "MX_FWD@fwd.example", alias, true},
		{"a bounce the relay wrote", "mx_fwd@fwd.example", bounce, false},
		{"another login", "fwd_out@fwd.example", alias, false},
		{"no login", "", alias, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := testutil.ToFloat64(sealResults.WithLabelValues("not_forwarded"))
			queries := tb.count()
			cl := milter.NewClientWithOptions("tcp", ln.Addr().String(), milter.ClientOptions{
				ActionMask: milter.OptAddHeader, ProtocolMask: milter.OptNoConnect | milter.OptNoHelo | milter.OptNoRcptTo,
				ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
			})
			t.Cleanup(func() { _ = cl.Close() })
			sess, err := cl.Session()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.Close() }()
			if tc.login != "" {
				if err := sess.Macros(milter.CodeMail, "{auth_authen}", tc.login); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := sess.Mail("<tester@ext.example>", nil); err != nil {
				t.Fatal(err)
			}
			fields, body := parseMessage(t, []byte(tc.msg))
			for _, f := range fields {
				if _, err := sess.HeaderField(f.name, strings.TrimLeft(f.value, " ")); err != nil {
					t.Fatal(err)
				}
			}
			eoh, err := sess.HeaderEnd()
			if err != nil {
				t.Fatal(err)
			}
			sealed := false
			if eoh.Code == milter.ActContinue {
				mods, _, err := sess.BodyReadFrom(strings.NewReader(string(body)))
				if err != nil {
					t.Fatal(err)
				}
				sealed = len(mods) == 3
			}
			if sealed != tc.sealed {
				t.Fatalf("sealed = %v, want %v", sealed, tc.sealed)
			}
			if moved := testutil.ToFloat64(sealResults.WithLabelValues("not_forwarded")) - before; tc.sealed == (moved == 1) {
				t.Errorf("not_forwarded moved by %v", moved)
			}
			if !tc.sealed && tb.count() != queries {
				t.Error("a key was read for a message that is not sealed")
			}
		})
	}
}

// SEAL_FOR_LOGINS is read without case and spaces; a login with a space
// inside stops the load.
func TestSealForLoginsFromTheEnvironment(t *testing.T) {
	t.Setenv("SEAL_DOMAIN", "fwd.example")
	t.Setenv("AUTHSERV_ID", authserv)
	t.Setenv("DB_DSN", "x")
	t.Setenv("KEY_DECRYPT", "none")
	t.Setenv("SEAL_FOR_LOGINS", " MX_FWD@fwd.example , other@fwd.example,")
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.sealLogins) != 2 || !c.sealLogins["mx_fwd@fwd.example"] || !c.sealLogins["other@fwd.example"] {
		t.Errorf("sealLogins = %v", c.sealLogins)
	}
	t.Setenv("SEAL_FOR_LOGINS", "a b@fwd.example")
	if _, err := loadConfig(); err == nil {
		t.Error("a login with a space was taken")
	}
}
