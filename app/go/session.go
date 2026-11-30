package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/textproto"
	"strings"
	"time"

	"github.com/0kaba0hub/go-milter"
)

// lookupTimeout bounds one key lookup: a database query and a Vault decrypt.
const lookupTimeout = 10 * time.Second

// session seals one message as it streams: the headers are kept, the body
// only goes through the hashers.
type session struct {
	keys       *keyCache
	dns        keyResolver
	sealDomain string
	authservID string
	// sealOnly is the header field a message must have to be sealed; empty
	// seals every message.
	sealOnly string
	// sealLogins are SEAL_FOR_LOGINS: a message from one of these SASL logins
	// is sealed without the header too, when this ADMD's MX checked it.
	sealLogins map[string]bool
	// login is the client's SASL login ({auth_authen}), empty without one.
	login string
	// dnsTimeout is one deadline for every key lookup of a message.
	dnsTimeout time.Duration
	now        func() time.Time

	fields  []field
	queueID string

	chain chain
	key   key
	// ours hashes the body for the new AMS, relaxed; theirs for the newest
	// AMS the message came with, in that one's canonicalization.
	ours, theirs *bodyHasher
	sealing      bool
}

func (s *session) reset() {
	s.fields, s.queueID, s.login = nil, "", ""
	s.chain, s.key = chain{}, key{}
	s.ours, s.theirs, s.sealing = nil, nil, false
}

func (s *session) Connect(string, string, uint16, net.IP, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

func (s *session) Helo(string, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

// MailFrom keeps the SASL login, which Postfix sends with MAIL FROM.
func (s *session) MailFrom(_ string, m *milter.Modifier) (milter.Response, error) {
	s.reset()
	s.login = strings.ToLower(strings.TrimSpace(m.Macros["{auth_authen}"]))
	return milter.RespContinue, nil
}

func (s *session) RcptTo(string, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

// Header keeps the field as it came. The milter protocol this library speaks
// (version 2) has Postfix drop the space after the colon; it is put back,
// the usual one, so a simple-canonicalized AMS checks on the original bytes.
func (s *session) Header(name, value string, _ *milter.Modifier) (milter.Response, error) {
	v := strings.ReplaceAll(value, "\r\n", "\n")
	v = strings.ReplaceAll(v, "\n", "\r\n")
	if v != "" && v[0] != ' ' && v[0] != '\t' {
		v = " " + v
	}
	s.fields = append(s.fields, field{name: name, value: v})
	return milter.RespContinue, nil
}

// Headers decides whether the message gets a seal; one that will not is
// accepted here, so the MTA sends no body for it.
func (s *session) Headers(_ textproto.MIMEHeader, m *milter.Modifier) (milter.Response, error) {
	s.queueID = m.Macros["i"]
	log := slog.With("queue_id", s.queueID)
	if s.sealOnly != "" && !s.has(s.sealOnly) && !s.forwardedByLogin() {
		// Not passed on: a message this side wrote itself has nothing for
		// ARC to vouch for.
		sealResults.WithLabelValues("not_forwarded").Inc()
		log.Debug("arc: not sealed, not a forwarded message", "needs", s.sealOnly)
		return milter.RespAccept, nil
	}
	s.chain = collect(s.fields)
	switch {
	case s.chain.lastCV() == cvFail:
		// RFC 8617 5.1 step 2: a chain an earlier hop declared failed ends there.
		sealResults.WithLabelValues("chain_failed").Inc()
		log.Info("arc: not sealed, the last ARC-Seal says cv=fail", "instance", s.chain.n)
		return milter.RespAccept, nil
	case max(s.chain.n, s.chain.highest) >= maxInstance:
		sealResults.WithLabelValues("instance_limit").Inc()
		log.Warn("arc: not sealed, the chain is at its last instance", "instance", max(s.chain.n, s.chain.highest))
		return milter.RespAccept, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	k, ok, err := s.keys.lookup(ctx, s.sealDomain)
	cancel()
	if err != nil {
		// Only a key never cached and unreadable now: the relay retries,
		// rather than sending a forward that strict DMARC would refuse.
		sealResults.WithLabelValues("tempfail_key").Inc()
		log.Warn("arc: tempfail, the key cannot be read", "domain", s.sealDomain, "err", err)
		return milter.RespTempFail, nil
	}
	if !ok {
		sealResults.WithLabelValues("no_key").Inc()
		log.Warn("arc: not sealed, no ARC key row for the seal domain", "domain", s.sealDomain)
		return milter.RespAccept, nil
	}
	s.key, s.sealing = k, true
	s.ours = newBodyHasher(true, -1)
	if s.chain.n > 0 && s.chain.broken == "" {
		t := s.chain.sets[s.chain.n].amsTags
		_, relaxed, cerr := parseCanon(t["c"])
		var limit int64 = -1
		if l, has := t["l"]; has {
			_, _ = fmt.Sscan(l, &limit)
		}
		if cerr == nil {
			s.theirs = newBodyHasher(relaxed, limit)
		}
	}
	return milter.RespContinue, nil
}

func (s *session) BodyChunk(chunk []byte, _ *milter.Modifier) (milter.Response, error) {
	if s.ours != nil {
		_, _ = s.ours.Write(chunk)
	}
	if s.theirs != nil {
		_, _ = s.theirs.Write(chunk)
	}
	return milter.RespContinue, nil
}

// forwardedByLogin says whether a relay of ours passed the message on under a
// login of SEAL_FOR_LOGINS, as relay-mx does an alias to an outside address.
// It needs this ADMD's Authentication-Results: mail that came in through the
// MX has it, a bounce the relay wrote itself does not, and that is not
// forwarded mail.
func (s *session) forwardedByLogin() bool {
	return s.login != "" && s.sealLogins[s.login] && s.authResults() != ""
}

// has says whether the message came with the header field, without case.
func (s *session) has(name string) bool {
	for _, f := range s.fields {
		if strings.EqualFold(f.name, name) {
			return true
		}
	}
	return false
}

// authResults is the value of the first Authentication-Results this ADMD
// added, without the space after the colon; empty when there is none.
func (s *session) authResults() string {
	for _, f := range s.fields {
		if !strings.EqualFold(f.name, "Authentication-Results") {
			continue
		}
		v := strings.TrimLeft(f.value, " \t\r\n")
		head, _, _ := strings.Cut(relaxedValue(v), ";")
		id, _, _ := strings.Cut(strings.TrimSpace(head), " ")
		if strings.EqualFold(id, s.authservID) {
			return v
		}
	}
	return ""
}

// Body checks the chain and adds the new set on top: AS, AMS, AAR.
func (s *session) Body(m *milter.Modifier) (milter.Response, error) {
	defer s.reset()
	if q := m.Macros["i"]; q != "" {
		s.queueID = q
	}
	if !s.sealing {
		return milter.RespAccept, nil
	}
	log := slog.With("queue_id", s.queueID, "domain", s.key.domain)
	var theirSum []byte
	if s.theirs != nil {
		theirSum = s.theirs.Sum()
	}
	bodyFor := func(bool, int64) []byte { return theirSum }

	ctx, cancel := context.WithTimeout(context.Background(), s.dnsTimeout)
	cv, why, err := s.chain.validate(ctx, s.fields, bodyFor, s.dns)
	cancel()
	if errors.Is(err, errSimpleUnverifiable) {
		sealResults.WithLabelValues("simple_unverifiable").Inc()
		log.Warn("arc: not sealed, the newest AMS signs simple header bytes this milter cannot rebuild", "why", why)
		return milter.RespAccept, nil
	}
	if err != nil {
		// A cv=fail seal would spoil the chain for good over a lookup that
		// may answer in a minute: the relay keeps the message and retries.
		sealResults.WithLabelValues("tempfail_dns").Inc()
		log.Warn("arc: tempfail, a key could not be looked up", "err", err)
		return milter.RespTempFail, nil
	}
	// Past a broken field too: a new set never repeats a number there.
	n := max(s.chain.n, s.chain.highest) + 1
	results := s.authResults()
	if results == "" {
		log.Info("arc: no Authentication-Results from this ADMD, the AAR says none", "authserv_id", s.authservID)
	}
	aar, ams, as, err := seal(s.key, s.chain, s.fields, s.ours.Sum(), n, cv, s.authservID, results, s.now())
	if err != nil {
		sealResults.WithLabelValues("error").Inc()
		log.Error("arc: not sealed", "err", err)
		return milter.RespAccept, nil
	}
	for _, h := range [][2]string{{hdrAAR, aar}, {hdrAMS, ams}, {hdrAS, as}} {
		// The MTA writes the space after the colon itself.
		if err := m.InsertHeader(0, h[0], strings.TrimLeft(h[1], " ")); err != nil {
			sealResults.WithLabelValues("error").Inc()
			return nil, fmt.Errorf("arc: insert %s: %w", h[0], err)
		}
	}
	sealResults.WithLabelValues("sealed").Inc()
	chainResults.WithLabelValues(cv).Inc()
	log.Info("arc: sealed", "instance", n, "cv", cv, "why", why, "selector", s.key.selector)
	return milter.RespAccept, nil
}

func (s *session) Abort(*milter.Modifier) error {
	s.reset()
	return nil
}
