// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package dnscheck

import (
	"strings"
	"testing"

	"github.com/securqbit/midwatch/internal/dnsx"
	"github.com/securqbit/midwatch/internal/netpath"
	"github.com/securqbit/midwatch/internal/report"
)

func newState(tunneled bool) *state {
	s := &state{m: report.NewModule("dns", "DNS interception", report.KindInterception)}
	if tunneled {
		s.tunneled, s.pathName = true, "utun9"
	}
	return s
}

// Port 53 answered by a tunnel means the queries never reached the network, so
// the module cannot judge it either way: not D2, and not clean either.
func TestRedirectThroughTunnelIsInconclusive(t *testing.T) {
	s := newState(true)
	s.redirected = true
	s.deriveLevel()

	if s.m.Level == nil || s.m.Level.Code != "D?" {
		t.Fatalf("level = %+v, want D?", s.m.Level)
	}
	if s.m.Level.Score != 0 {
		t.Errorf("level score = %d, want 0 so an inconclusive module cannot drive the verdict", s.m.Level.Score)
	}
	if !strings.Contains(s.m.Level.Summary, "utun9") {
		t.Errorf("summary does not name the tunnel: %q", s.m.Level.Summary)
	}
}

// The same evidence without a tunnel is exactly what D2 is for. This is the
// regression that matters: the tunnel carve-out must not swallow real
// interception.
func TestRedirectWithoutTunnelStaysD2(t *testing.T) {
	s := newState(false)
	s.redirected = true
	s.deriveLevel()

	if s.m.Level == nil || s.m.Level.Code != "D2" {
		t.Fatalf("level = %+v, want D2", s.m.Level)
	}
	if s.m.Level.Score != 2 {
		t.Errorf("level score = %d, want 2", s.m.Level.Score)
	}
}

// Forged answers are attributable to whoever produced them, tunnel or not, so
// the escalation must survive.
func TestForgeryStillEscalatesThroughTunnel(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*state)
		want  string
	}{
		{"forged", func(s *state) { s.forged = true }, "D4"},
		{"encrypted MITM", func(s *state) { s.encryptedMTM = true }, "D4"},
		{"hijacked", func(s *state) { s.hijacked = true }, "D3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newState(true)
			s.redirected = true
			tc.setup(s)
			s.deriveLevel()

			if s.m.Level == nil || s.m.Level.Code != tc.want {
				t.Fatalf("level = %+v, want %s even behind a tunnel", s.m.Level, tc.want)
			}
		})
	}
}

// Lock-in measured through a tunnel describes the tunnel's resolver, not the
// network, so it must not grade the network D1. It is still named in the
// summary, and the summary must not claim the answers were correctly signed.
func TestTunnelLockInIsInconclusive(t *testing.T) {
	s := newState(true)
	s.redirected = true
	s.noDNSSEC = true
	s.noteLockIn(true)
	s.anchorsMatched = true
	s.deriveLevel()

	if s.m.Level == nil || s.m.Level.Code != "D?" {
		t.Fatalf("level = %+v, want D?", s.m.Level)
	}
	if s.m.Level.Score != 0 {
		t.Errorf("level score = %d, want 0", s.m.Level.Score)
	}
	for _, want := range []string{"utun9", "does not validate DNSSEC"} {
		if !strings.Contains(s.m.Level.Summary, want) {
			t.Errorf("summary missing %q: %q", want, s.m.Level.Summary)
		}
	}
	if strings.Contains(s.m.Level.Summary, "correctly signed") {
		t.Errorf("summary claims signatures were checked: %q", s.m.Level.Summary)
	}
}

// A tunnel that does not intercept port 53 but still blocks encrypted DNS is
// equally the tunnel's policy, and the summary must not say port 53 was
// answered by it.
func TestTunnelLockInWithoutRedirectIsInconclusive(t *testing.T) {
	s := newState(true)
	s.lockedIn = true
	s.noteLockIn(true)
	s.deriveLevel()

	if s.m.Level == nil || s.m.Level.Code != "D?" {
		t.Fatalf("level = %+v, want D?", s.m.Level)
	}
	if !strings.HasPrefix(s.m.Level.Summary, "Lookups travel inside utun9") {
		t.Errorf("summary = %q, want it to open with the tunnel carrying the lookups", s.m.Level.Summary)
	}
	if !strings.Contains(s.m.Level.Summary, "restricts which resolvers can be reached") {
		t.Errorf("summary does not name the restriction: %q", s.m.Level.Summary)
	}
}

// A split tunnel can leave the network's own resolver outside it. Lock-in
// measured there is the network's, so D1 must win over the inconclusive case
// even with tunnel-side evidence alongside it.
func TestSplitTunnelNetworkLockInStaysD1(t *testing.T) {
	s := newState(true)
	s.redirected = true
	s.noDNSSEC = true
	s.noteLockIn(false)
	s.noteLockIn(true)
	s.deriveLevel()

	if s.m.Level == nil || s.m.Level.Code != "D1" {
		t.Fatalf("level = %+v, want D1", s.m.Level)
	}
}

// Without a tunnel every lock-in signal is the network's: the tunnel carve-out
// must not change D1 anywhere else.
func TestOffTunnelLockInStaysD1(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*state)
	}{
		{"rewritten", func(s *state) { s.rewritten = true }},
		{"locked in", func(s *state) { s.lockedIn = true }},
		{"no dnssec", func(s *state) { s.noDNSSEC = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newState(false)
			tc.setup(s)
			s.noteLockIn(s.tunneled)
			s.deriveLevel()

			if s.m.Level == nil || s.m.Level.Code != "D1" {
				t.Fatalf("level = %+v, want D1", s.m.Level)
			}
		})
	}
}

// The inconclusive summary may only vouch for what was verified.
func TestInconclusiveClaimsOnlyWhatWasVerified(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		anchors, dnssec          bool
		wantConsistent, wantSign bool
	}{
		{"nothing verified", false, false, false, false},
		{"anchors only", true, false, true, false},
		{"anchors and dnssec", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newState(true)
			s.redirected = true
			s.anchorsMatched, s.dnssecValidated = tc.anchors, tc.dnssec
			s.deriveLevel()

			sum := s.m.Level.Summary
			if got := strings.Contains(sum, "consistent"); got != tc.wantConsistent {
				t.Errorf("claims consistency = %v, want %v: %q", got, tc.wantConsistent, sum)
			}
			if got := strings.Contains(sum, "correctly signed"); got != tc.wantSign {
				t.Errorf("claims signatures = %v, want %v: %q", got, tc.wantSign, sum)
			}
			if !strings.HasSuffix(sum, "Re-run with the tunnel disconnected to measure the network.") {
				t.Errorf("summary does not end with the re-run advice: %q", sum)
			}
		})
	}
}

func TestThroughTunnel(t *testing.T) {
	routes := map[string]netpath.Path{
		"192.168.1.1": {Interface: "en0"},
		"10.64.0.1":   {Interface: "utun9", Tunneled: true},
	}
	udp := func(addr string) dnsx.Resolver {
		return dnsx.Resolver{Name: "system", Transport: dnsx.UDP, Addr: addr}
	}
	for _, tc := range []struct {
		name     string
		tunneled bool
		r        dnsx.Resolver
		want     bool
	}{
		{"off tunnel", false, udp("10.64.0.1:53"), false},
		{"lan resolver outside a split tunnel", true, udp("192.168.1.1:53"), false},
		{"vpn resolver inside the tunnel", true, udp("10.64.0.1:53"), true},
		{"route unknown follows the default route", true, udp("203.0.113.9:53"), true},
		{"loopback daemon", true, udp("127.0.0.1:53"), true},
		{"link-local with zone", true, udp("[fe80::1%en0]:53"), false},
		{"doh url", true, dnsx.Resolver{Transport: dnsx.DoH, Addr: "https://dns.quad9.net/dns-query"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newState(tc.tunneled)
			s.route = func(ip string) netpath.Path { return routes[ip] }
			if got := s.throughTunnel(tc.r); got != tc.want {
				t.Errorf("throughTunnel(%s) = %v, want %v", tc.r.Addr, got, tc.want)
			}
		})
	}
}

// A resolver outside a split tunnel keeps full severity even though a tunnel
// owns the default route.
func TestPolicySeverityViaIgnoresDefaultRoute(t *testing.T) {
	s := newState(true)
	if got := s.policySeverityVia(false, report.SevMedium); got != report.SevMedium {
		t.Errorf("policySeverityVia(outside tunnel) = %v, want medium", got)
	}
	if got := s.policySeverityVia(true, report.SevMedium); got != report.SevInfo {
		t.Errorf("policySeverityVia(through tunnel) = %v, want info", got)
	}
	if got := s.attributeVia(false, "detail"); got != "detail" {
		t.Errorf("attributeVia(outside tunnel) rewrote the detail: %q", got)
	}
}

func TestProse(t *testing.T) {
	for _, tc := range []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"a"}, "a"},
		{[]string{"a", "b"}, "a and b"},
		{[]string{"a", "b", "c"}, "a, b and c"},
	} {
		if got := prose(tc.in); got != tc.want {
			t.Errorf("prose(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPolicySeverityDowngradesOnlyBehindTunnel(t *testing.T) {
	if got := newState(false).policySeverity(report.SevMedium); got != report.SevMedium {
		t.Errorf("policySeverity off-tunnel = %v, want medium", got)
	}
	if got := newState(true).policySeverity(report.SevMedium); got != report.SevInfo {
		t.Errorf("policySeverity behind tunnel = %v, want info", got)
	}
}

func TestAttributeNamesTheTunnel(t *testing.T) {
	const detail = "Encrypted DNS is unreachable."
	if got := newState(false).attribute(detail); got != detail {
		t.Errorf("attribute off-tunnel rewrote the detail: %q", got)
	}
	got := newState(true).attribute(detail)
	if !strings.HasPrefix(got, detail) {
		t.Errorf("attribute dropped the original detail: %q", got)
	}
	if !strings.Contains(got, "utun9") {
		t.Errorf("attribute does not name the tunnel: %q", got)
	}
}
