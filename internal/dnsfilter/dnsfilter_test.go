package dnsfilter

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"adnesia/internal/filter"
	"adnesia/internal/stats"
)

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0xbeef, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var (
	client = net.IPv4(10, 111, 222, 2)
	server = net.IPv4(10, 111, 222, 1)
)

func packet(t *testing.T, dns []byte) []byte {
	t.Helper()
	pkt := buildUDP4(client, server, 40001, 53, dns)
	if pkt == nil {
		t.Fatal("buildUDP4 returned nil")
	}
	return pkt
}

func newFilter(t *testing.T) (*Filter, *stats.Stats, *[][]byte) {
	t.Helper()
	e := filter.NewEngine()
	e.AddListCat([]byte("||ads.example.com^\n||tracker.net^$third-party\n"), filter.CatAds)
	st := stats.New(10)
	var forwarded [][]byte
	f := New(Options{Engine: e, Stats: st})
	f.forward = func(q []byte, ups []string) ([]byte, error) {
		forwarded = append(forwarded, q)
		if len(ups) == 0 {
			return nil, errors.New("no upstreams")
		}
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: binary.BigEndian.Uint16(q[0:2]), Response: true})
		_ = b.StartQuestions()
		out, _ := b.Finish()
		return out, nil
	}
	return f, st, &forwarded
}

func parseReply(t *testing.T, pkt []byte) (udp4, dnsmessage.Header, []dnsmessage.Resource) {
	t.Helper()
	u, ok := parseUDP4(pkt)
	if !ok {
		t.Fatalf("reply is not an IPv4 UDP packet: % x", pkt[:min(len(pkt), 32)])
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(u.payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	return u, hdr, answers
}

func TestBlockedHostAnsweredWithNullAddress(t *testing.T) {
	f, st, forwarded := newFilter(t)
	reply := f.Handle(packet(t, query(t, "ads.example.com.", dnsmessage.TypeA)))
	if reply == nil {
		t.Fatal("no reply for a blocked host")
	}
	u, hdr, answers := parseReply(t, reply)
	if !u.src.Equal(server) || !u.dst.Equal(client) || u.srcPort != 53 || u.dstPort != 40001 {
		t.Errorf("reply addressing wrong: %v:%d -> %v:%d", u.src, u.srcPort, u.dst, u.dstPort)
	}
	if hdr.ID != 0xbeef || !hdr.Response || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("header: %+v", hdr)
	}
	if len(answers) != 1 {
		t.Fatalf("want one A answer, got %d", len(answers))
	}
	if a, ok := answers[0].Body.(*dnsmessage.AResource); !ok || a.A != [4]byte{} {
		t.Errorf("answer = %#v, want 0.0.0.0", answers[0].Body)
	}
	if len(*forwarded) != 0 {
		t.Error("a blocked query must not reach the upstream")
	}
	if snap := st.Snapshot(); snap.Blocked != 1 || len(snap.Recent) != 1 || snap.Recent[0].Host != "ads.example.com" {
		t.Errorf("stats not recorded: %+v", snap)
	}

	reply = f.Handle(packet(t, query(t, "ads.example.com.", dnsmessage.TypeAAAA)))
	_, _, answers = parseReply(t, reply)
	if len(answers) != 1 {
		t.Fatalf("want one AAAA answer, got %d", len(answers))
	}
	if a, ok := answers[0].Body.(*dnsmessage.AAAAResource); !ok || a.AAAA != [16]byte{} {
		t.Errorf("AAAA answer = %#v, want ::", answers[0].Body)
	}
}

func TestAllowedHostForwarded(t *testing.T) {
	f, st, forwarded := newFilter(t)
	for _, name := range []string{"example.com.", "tracker.net."} { // third-party-only rules do not block a host
		reply := f.Handle(packet(t, query(t, name, dnsmessage.TypeA)))
		if reply == nil {
			t.Fatalf("%s: no reply", name)
		}
		_, hdr, _ := parseReply(t, reply)
		if !hdr.Response || hdr.ID != 0xbeef {
			t.Errorf("%s: upstream answer not relayed: %+v", name, hdr)
		}
	}
	if len(*forwarded) != 2 {
		t.Errorf("forwarded %d queries, want 2", len(*forwarded))
	}
	if st.Snapshot().Blocked != 0 {
		t.Error("nothing should be counted as blocked")
	}
}

func TestDisabledForwardsEverything(t *testing.T) {
	f, _, forwarded := newFilter(t)
	f.opts.Enabled = func() bool { return false }
	f.Handle(packet(t, query(t, "ads.example.com.", dnsmessage.TypeA)))
	if len(*forwarded) != 1 {
		t.Error("with filtering off the query must be forwarded")
	}
}

func TestIgnoresWhatIsNotADNSQuery(t *testing.T) {
	f, _, forwarded := newFilter(t)
	cases := map[string][]byte{
		"empty":       {},
		"ipv6":        append([]byte{0x60}, make([]byte, 60)...),
		"tcp":         func() []byte { p := packet(t, query(t, "a.b.", dnsmessage.TypeA)); p[9] = 6; return p }(),
		"other port":  buildUDP4(client, server, 40001, 5353, query(t, "a.b.", dnsmessage.TypeA)),
		"dns reply":   packet(t, func() []byte { q := query(t, "a.b.", dnsmessage.TypeA); q[2] |= 0x80; return q }()),
		"garbage dns": packet(t, []byte{1, 2, 3}),
		"truncated":   packet(t, query(t, "a.b.", dnsmessage.TypeA))[:30],
	}
	for name, pkt := range cases {
		if r := f.Handle(pkt); r != nil {
			t.Errorf("%s: unexpected reply", name)
		}
	}
	if len(*forwarded) != 0 {
		t.Errorf("nothing should have been forwarded, got %d", len(*forwarded))
	}
}

func TestUpstreamFailureGivesNoReply(t *testing.T) {
	f, _, _ := newFilter(t)
	f.opts.Upstream = func() []string { return nil }
	f.forward = func([]byte, []string) ([]byte, error) { return nil, errors.New("down") }
	if r := f.Handle(packet(t, query(t, "example.com.", dnsmessage.TypeA))); r != nil {
		t.Error("a failed forward must not fabricate an answer")
	}
}

func TestChecksums(t *testing.T) {
	pkt := packet(t, query(t, "example.com.", dnsmessage.TypeA))
	if checksum(pkt[:20], 0) != 0 {
		t.Error("IPv4 header checksum does not verify")
	}
	udp := pkt[20:]
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], client.To4())
	copy(pseudo[4:8], server.To4())
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))
	if checksum(udp, sumBytes(pseudo)) != 0 {
		t.Error("UDP checksum does not verify")
	}
}
