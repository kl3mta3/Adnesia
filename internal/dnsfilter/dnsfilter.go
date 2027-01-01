// Package dnsfilter answers the DNS queries an Android VPN hands Adnesia.
//
// On Android an app cannot set a system proxy or install a packet driver; the
// one capture point is a VpnService. Adnesia's VPN routes exactly one address
// through its tunnel, the virtual DNS server it advertises, so the only
// packets that arrive here are UDP DNS queries from every app on the device.
// A query for a host the filter lists block is answered with 0.0.0.0 (and ::
// for AAAA), which is how AdGuard, Blokada and the rest block ad and tracker
// domains inside apps without touching their traffic. Everything else is
// forwarded to the real resolver and the answer written back into the tunnel.
//
// Only host-level rules apply (see filter.Engine.HostBlocked): a DNS answer
// cannot tell a script from an image, so it blocks conservatively.
package dnsfilter

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"adnesia/internal/filter"
	"adnesia/internal/stats"
)

// DefaultUpstreams answer when the device's own resolvers are unknown.
var DefaultUpstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}

// Options configures a Filter.
type Options struct {
	Engine   *filter.Engine
	Enabled  func() bool     // nil means always filtering
	Stats    *stats.Stats    // optional
	Upstream func() []string // "ip:port" resolvers to forward to; nil or empty uses DefaultUpstreams
	Log      *slog.Logger
}

// Filter reads IP packets from a tunnel and answers the DNS queries in them.
type Filter struct {
	opts    Options
	forward func(query []byte, upstreams []string) ([]byte, error)

	writeMu sync.Mutex
	sem     chan struct{}
}

const (
	blockedTTL   = 60 // seconds; short, so unblocking takes effect quickly
	maxInflight  = 64
	maxPacket    = 65535
	queryTimeout = 3 * time.Second
)

// New builds a Filter.
func New(opts Options) *Filter {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Filter{opts: opts, forward: forwardUDP, sem: make(chan struct{}, maxInflight)}
}

// Serve reads packets from tun until ctx ends or the read fails, answering
// each DNS query in its own goroutine. It returns nil when ctx ended.
func (f *Filter) Serve(ctx context.Context, tun io.ReadWriter) error {
	buf := make([]byte, maxPacket)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case f.sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		go func() {
			defer func() { <-f.sem }()
			if resp := f.Handle(pkt); resp != nil {
				f.writeMu.Lock()
				_, _ = tun.Write(resp)
				f.writeMu.Unlock()
			}
		}()
	}
}

// Handle answers one IP packet: the reply packet to write back, or nil when
// the packet is not a DNS query we can answer (it is dropped; nothing else is
// routed into the tunnel anyway).
func (f *Filter) Handle(pkt []byte) []byte {
	u, ok := parseUDP4(pkt)
	if !ok || u.dstPort != 53 {
		return nil
	}
	reply := f.answer(u.payload)
	if reply == nil {
		return nil
	}
	return buildUDP4(u.dst, u.src, u.dstPort, u.srcPort, reply)
}

// answer returns the DNS reply for query, or nil if there is none to give.
func (f *Filter) answer(query []byte) []byte {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil || hdr.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return f.forwardOrNil(query)
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")

	if f.filtering() && f.opts.Engine != nil {
		if blocked, cat := f.opts.Engine.HostBlocked(name); blocked {
			if f.opts.Stats != nil {
				f.opts.Stats.RecordBlocked(cat, name, "dns://"+name)
			}
			f.opts.Log.Debug("dns blocked", "name", name, "type", q.Type.String(), "cat", cat)
			return blockedReply(hdr, q)
		}
	}
	return f.forwardOrNil(query)
}

func (f *Filter) filtering() bool {
	return f.opts.Enabled == nil || f.opts.Enabled()
}

func (f *Filter) forwardOrNil(query []byte) []byte {
	ups := DefaultUpstreams
	if f.opts.Upstream != nil {
		if u := f.opts.Upstream(); len(u) > 0 {
			ups = u
		}
	}
	resp, err := f.forward(query, ups)
	if err != nil {
		f.opts.Log.Debug("dns forward failed", "err", err)
		return nil
	}
	return resp
}

// blockedReply builds a NOERROR answer that points the name nowhere: 0.0.0.0
// for A, :: for AAAA, and an empty answer section for anything else.
func blockedReply(hdr dnsmessage.Header, q dnsmessage.Question) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 128), dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		OpCode:             hdr.OpCode,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
		RCode:              dnsmessage.RCodeSuccess,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if err := b.Question(q); err != nil {
		return nil
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: blockedTTL}
	switch q.Type {
	case dnsmessage.TypeA:
		_ = b.AResource(rh, dnsmessage.AResource{})
	case dnsmessage.TypeAAAA:
		_ = b.AAAAResource(rh, dnsmessage.AAAAResource{})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forwardUDP sends query to the first upstream that answers in time.
func forwardUDP(query []byte, upstreams []string) ([]byte, error) {
	var lastErr error
	for _, up := range upstreams {
		resp, err := exchange(query, up)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("dnsfilter: no upstream resolvers")
	}
	return nil, lastErr
}

func exchange(query []byte, upstream string) ([]byte, error) {
	c, err := net.DialTimeout("udp", upstream, queryTimeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(queryTimeout))
	if _, err := c.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// udp4 is one IPv4/UDP datagram taken apart.
type udp4 struct {
	src, dst         net.IP
	srcPort, dstPort uint16
	payload          []byte
}

// parseUDP4 picks an unfragmented IPv4 UDP datagram out of a raw packet.
func parseUDP4(pkt []byte) (udp4, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return udp4{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return udp4{}, false
	}
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total < ihl+8 || total > len(pkt) {
		return udp4{}, false
	}
	if pkt[9] != 17 { // not UDP
		return udp4{}, false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 || pkt[6]&0x20 != 0 { // fragment
		return udp4{}, false
	}
	udp := pkt[ihl:total]
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < 8 || ulen > len(udp) {
		return udp4{}, false
	}
	return udp4{
		src:     net.IP(append([]byte(nil), pkt[12:16]...)),
		dst:     net.IP(append([]byte(nil), pkt[16:20]...)),
		srcPort: binary.BigEndian.Uint16(udp[0:2]),
		dstPort: binary.BigEndian.Uint16(udp[2:4]),
		payload: udp[8:ulen],
	}, true
}

// buildUDP4 wraps payload in UDP and IPv4 headers with valid checksums.
func buildUDP4(src, dst net.IP, srcPort, dstPort uint16, payload []byte) []byte {
	src, dst = src.To4(), dst.To4()
	if src == nil || dst == nil || 28+len(payload) > maxPacket {
		return nil
	}
	ulen := 8 + len(payload)
	pkt := make([]byte, 20+ulen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+ulen))
	pkt[6] = 0x40 // don't fragment
	pkt[8] = 64   // TTL
	pkt[9] = 17   // UDP
	copy(pkt[12:16], src)
	copy(pkt[16:20], dst)
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20], 0))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(ulen))
	copy(udp[8:], payload)
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], src)
	copy(pseudo[4:8], dst)
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(ulen))
	sum := checksum(udp, sumBytes(pseudo))
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], sum)
	return pkt
}

func sumBytes(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

// checksum is the ones'-complement Internet checksum of b, seeded with an
// already-summed prefix (the pseudo-header).
func checksum(b []byte, seed uint32) uint16 {
	s := seed + sumBytes(b)
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}
