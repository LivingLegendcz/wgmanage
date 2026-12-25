package fwcheck

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"sort"

	"golang.org/x/sys/unix"
)

// Result is the answer for one kind of packet.
type Result string

const (
	Allowed Result = "allowed"
	Blocked Result = "blocked"
	// Partial: it depends on something the question left open, e.g. only
	// some ports or some addresses pass.
	Partial Result = "partial"
	// Unknown: a rule uses a condition this package cannot evaluate.
	Unknown Result = "unknown"
)

// Packet describes the first packet of a connection. A zero field means
// "any": rules that depend on it give Partial.
type Packet struct {
	In, Out  string // interface names; Out "" = addressed to the server itself
	V6       bool
	Src, Dst netip.Prefix // an address (/32, /128) or a whole network
	Proto    uint8        // IPPROTO_TCP / IPPROTO_UDP
	DstPort  uint16
}

// netfilter verdicts and nftables' own ones (linux/netfilter/nf_tables.h).
const (
	nfDrop      = 0
	nfAccept    = 1
	nfStolen    = 2
	nfQueue     = 3
	nftContinue = -1
	nftBreak    = -2
	nftJump     = -3
	nftGoto     = -4
	nftReturn   = -5
)

type verdict struct {
	code  int32
	chain string
}

// tri is a match result: no, yes, or maybe (depends on something unknown).
type tri int

const (
	no tri = iota
	yes
	maybe
)

func (t tri) not() tri {
	switch t {
	case yes:
		return no
	case no:
		return yes
	}
	return maybe
}

// outcome is the set of ends a packet may reach in a chain.
type outcome uint8

const (
	canAccept outcome = 1 << iota
	canDrop
)

// value is a register content of which only some bits may be known. opaque
// marks bits this package has no idea about, as opposed to bits the question
// left open.
type value struct{ data, known, opaque []byte }

func known(b []byte) value {
	return value{data: b, known: bytes.Repeat([]byte{0xff}, len(b)), opaque: make([]byte, len(b))}
}
func open(n int) value {
	return value{data: make([]byte, n), known: make([]byte, n), opaque: make([]byte, n)}
}
func opaque(n int) value {
	v := open(n)
	for i := range v.opaque {
		v.opaque[i] = 0xff
	}
	return v
}

// bounds returns the smallest and the largest possible value.
func (v value) bounds() (lo, hi []byte) {
	lo, hi = make([]byte, len(v.data)), make([]byte, len(v.data))
	for i := range v.data {
		lo[i] = v.data[i] & v.known[i]
		hi[i] = v.data[i] | ^v.known[i]
	}
	return lo, hi
}

func (v value) hasOpaque() bool {
	for i := range v.opaque {
		if v.opaque[i]&^v.known[i] != 0 {
			return true
		}
	}
	return false
}

func (v value) equals(b []byte) tri {
	all := yes
	for i := range b {
		if (v.data[i]^b[i])&v.known[i] != 0 {
			return no
		}
		if v.known[i] != 0xff {
			all = maybe
		}
	}
	return all
}

// inRange tests lo <= v <= hi (all big-endian).
func (v value) inRange(lo, hi []byte) tri {
	min, max := v.bounds()
	switch {
	case bytes.Compare(max, lo) < 0 || bytes.Compare(min, hi) > 0:
		return no
	case bytes.Compare(min, lo) >= 0 && bytes.Compare(max, hi) <= 0:
		return yes
	}
	return maybe
}

// registers of the nftables virtual machine: 16 × 4 bytes.
type registers struct{ value }

func regOffset(r uint32) (int, bool) {
	switch {
	case r >= 1 && r <= 4: // NFT_REG_1 … NFT_REG_4, 16 bytes each
		return int(r-1) * 16, true
	case r >= 8 && r <= 23: // NFT_REG32_00 … NFT_REG32_15
		return int(r-8) * 4, true
	}
	return 0, false
}

func (r *registers) get(reg uint32, n int) (value, bool) {
	o, ok := regOffset(reg)
	if !ok || n <= 0 || o+n > len(r.data) {
		return value{}, false
	}
	return value{r.data[o : o+n], r.known[o : o+n], r.opaque[o : o+n]}, true
}

func (r *registers) put(reg uint32, v value) bool {
	o, ok := regOffset(reg)
	if !ok || o+len(v.data) > len(r.data) {
		return false
	}
	// The kernel clears the rest of the last 4-byte word.
	pad := (4 - len(v.data)%4) % 4
	z := known(make([]byte, pad))
	copy(r.data[o:], append(append([]byte{}, v.data...), z.data...))
	copy(r.known[o:], append(append([]byte{}, v.known...), z.known...))
	copy(r.opaque[o:], append(append([]byte{}, v.opaque...), z.opaque...))
	return true
}

// evaluator walks the chains for one packet.
type evaluator struct {
	rs        *Ruleset
	p         Packet
	hook      uint32
	netHdr    value
	transHdr  value
	sawOpaque bool // an undecidable condition took part in the result
	steps     int
	masq      tri // source NAT
	perhaps   int // > 0 inside a chain the packet only may enter
	// jumped is called for every jump that is certainly taken.
	jumped func(from, to chainKey, r rule)
}

func newEvaluator(rs *Ruleset, p Packet, hook uint32) *evaluator {
	e := &evaluator{rs: rs, p: p, hook: hook}
	putAddr := func(off int, a netip.Prefix) {
		if !a.IsValid() || a.Addr().Is6() != p.V6 {
			return
		}
		copy(e.netHdr.data[off:], a.Masked().Addr().AsSlice())
		for i := 0; i < a.Bits(); i++ {
			e.netHdr.known[off+i/8] |= 0x80 >> (i % 8)
		}
	}
	one := func(v value, off int, b ...byte) {
		copy(v.data[off:], b)
		copy(v.known[off:], bytes.Repeat([]byte{0xff}, len(b)))
	}
	if p.V6 {
		e.netHdr = opaque(40)
		one(e.netHdr, 0, 0x60)
		copy(e.netHdr.opaque[6:], make([]byte, 34))
		putAddr(8, p.Src)
		putAddr(24, p.Dst)
	} else {
		e.netHdr = opaque(20)
		one(e.netHdr, 0, 0x45)
		copy(e.netHdr.opaque[9:], make([]byte, 11))
		putAddr(12, p.Src)
		putAddr(16, p.Dst)
	}
	if p.Proto != 0 {
		one(e.netHdr, map[bool]int{true: 6, false: 9}[p.V6], p.Proto)
	}
	e.transHdr = opaque(20)
	copy(e.transHdr.opaque, make([]byte, 4)) // ports are part of the question
	if p.Proto == 0 {
		e.transHdr = open(20)
	}
	if p.DstPort != 0 {
		one(e.transHdr, 2, byte(p.DstPort>>8), byte(p.DstPort))
	}
	if p.Proto == unix.IPPROTO_TCP {
		one(e.transHdr, 13, 0x02) // SYN
	}
	return e
}

// Check evaluates every chain the packet passes. A packet to the server goes
// through prerouting and input, a forwarded one through prerouting, forward
// and postrouting; it needs to be accepted by all of them.
func (rs *Ruleset) Check(p Packet) Result {
	r, _ := rs.check(p, nil)
	return r
}

// CheckNAT is Check for a forwarded packet and also reports whether its
// source address is translated (masquerade / SNAT).
func (rs *Ruleset) CheckNAT(p Packet) (Result, Result) {
	r, e := rs.check(p, nil)
	return r, map[tri]Result{yes: Allowed, no: Blocked, maybe: Partial}[e.masq]
}

func (rs *Ruleset) check(p Packet, jumped func(from, to chainKey, r rule)) (Result, *evaluator) {
	hooks := []uint32{unix.NF_INET_PRE_ROUTING, unix.NF_INET_LOCAL_IN}
	if p.Out != "" {
		hooks = []uint32{unix.NF_INET_PRE_ROUTING, unix.NF_INET_FORWARD, unix.NF_INET_POST_ROUTING}
	}
	family := byte(unix.NFPROTO_IPV4)
	if p.V6 {
		family = unix.NFPROTO_IPV6
	}
	e := newEvaluator(rs, p, 0)
	e.jumped = jumped
	res := canAccept
	for _, h := range hooks {
		e.hook = h
		for _, c := range rs.bases {
			if c.hook != h || c.key.table.family != unix.NFPROTO_INET && c.key.table.family != family {
				continue
			}
			nat := c.typ == "nat"
			if nat && h != unix.NF_INET_POST_ROUTING {
				continue // rewrites the destination, does not filter
			}
			out, falls := e.chain(c, 0)
			if falls {
				if c.drop {
					out |= canDrop
				} else {
					out |= canAccept
				}
			}
			if nat {
				continue
			}
			if out == canDrop {
				return Blocked, e
			}
			res |= out
		}
	}
	switch {
	case res&canDrop == 0 && !rs.LegacyIPTables:
		return Allowed, e
	case e.sawOpaque || rs.LegacyIPTables:
		return Unknown, e
	default:
		return Partial, e
	}
}

const (
	maxDepth = 32
	maxSteps = 500000
)

// chain returns the verdicts the packet may get in c and whether it may
// leave c without one.
func (e *evaluator) chain(c *chain, depth int) (out outcome, falls bool) {
	if depth > maxDepth {
		e.sawOpaque = true
		return canAccept | canDrop, true
	}
	for _, r := range c.rule {
		if e.steps++; e.steps > maxSteps {
			e.sawOpaque = true
			return out | canAccept | canDrop, true
		}
		for _, h := range e.rule(c, r) {
			certain := h.match == yes
			switch h.v.code {
			case nfDrop:
				out |= canDrop
			case nfAccept, nfStolen:
				out |= canAccept
			case nfQueue: // a program in user space decides
				e.sawOpaque = true
				out |= canAccept | canDrop
			case nftReturn:
				falls = true
			case nftJump, nftGoto:
				next := e.rs.chains[chainKey{c.key.table, h.v.chain}]
				if next == nil {
					e.sawOpaque = true
					out |= canAccept | canDrop
					falls = true
					continue
				}
				if certain && e.perhaps == 0 && e.jumped != nil {
					e.jumped(c.key, next.key, r)
				}
				if !certain {
					e.perhaps++
				}
				o, f := e.chain(next, depth+1)
				if !certain {
					e.perhaps--
				}
				out |= o
				if h.v.code == nftGoto {
					falls = falls || f
				} else if f {
					certain = false // comes back, the next rule applies
				}
			default: // continue, break
				certain = false
			}
			if certain {
				return out, falls
			}
		}
	}
	return out, true
}

// hit is a verdict a rule gives, certainly or perhaps.
type hit struct {
	match tri
	v     verdict
}

// rule evaluates one rule. It returns the possible verdicts in order; none
// means the packet goes on to the next rule.
func (e *evaluator) rule(c *chain, r rule) []hit {
	regs := &registers{opaque(64)}
	m := yes
	isOpaque := false
	and := func(t tri, op bool) bool {
		if t == maybe {
			m = maybe
			isOpaque = isOpaque || op
		}
		return t != no
	}
	end := func(hs ...hit) []hit {
		for i := range hs {
			if m == maybe {
				hs[i].match = maybe
			}
		}
		e.sawOpaque = e.sawOpaque || isOpaque
		return hs
	}
	for _, x := range r {
		a := x.data
		switch x.name {
		case "counter", "log", "notrack", "objref", "dynset", "last", "ct_helper", "flow_offload", "secmark":
			// Side effects only.
		case "limit", "connlimit", "quota":
			// One packet stays below a limit: "limit rate" matches, "over" does not.
			flags, _ := a.u32(map[string]uint16{"limit": unix.NFTA_LIMIT_FLAGS, "connlimit": 2, "quota": unix.NFTA_QUOTA_FLAGS}[x.name])
			if flags&1 != 0 {
				return nil
			}
		case "meta":
			if dreg, ok := a.u32(unix.NFTA_META_DREG); ok {
				key, _ := a.u32(unix.NFTA_META_KEY)
				regs.put(dreg, e.meta(key))
			}
		case "ct":
			if dreg, ok := a.u32(unix.NFTA_CT_DREG); ok {
				key, _ := a.u32(unix.NFTA_CT_KEY)
				regs.put(dreg, ctValue(key))
			}
		case "fib":
			dreg, _ := a.u32(unix.NFTA_FIB_DREG)
			regs.put(dreg, e.fib(a))
		case "payload":
			if dreg, ok := a.u32(unix.NFTA_PAYLOAD_DREG); ok {
				regs.put(dreg, e.payload(a))
			}
		case "bitwise":
			bitwise(regs, a)
		case "byteorder":
			byteorder(regs, a)
		case "cmp":
			sreg, _ := a.u32(unix.NFTA_CMP_SREG)
			op, _ := a.u32(unix.NFTA_CMP_OP)
			d, _ := parseData(a[unix.NFTA_CMP_DATA])
			v, ok := regs.get(sreg, len(d))
			if !ok {
				and(maybe, true)
				continue
			}
			if !and(compare(v, op, d), v.hasOpaque()) {
				return nil
			}
		case "range":
			sreg, _ := a.u32(unix.NFTA_RANGE_SREG)
			op, _ := a.u32(unix.NFTA_RANGE_OP)
			lo, _ := parseData(a[unix.NFTA_RANGE_FROM_DATA])
			hi, _ := parseData(a[unix.NFTA_RANGE_TO_DATA])
			v, ok := regs.get(sreg, len(lo))
			if !ok || len(lo) != len(hi) {
				and(maybe, true)
				continue
			}
			t := v.inRange(lo, hi)
			if op != 0 { // NFT_RANGE_NEQ
				t = t.not()
			}
			if !and(t, v.hasOpaque()) {
				return nil
			}
		case "lookup":
			hs, t, op := e.lookup(c, regs, a)
			if hs != nil { // verdict map
				isOpaque = isOpaque || op
				return end(hs...)
			}
			if !and(t, op) {
				return nil
			}
		case "immediate":
			dreg, _ := a.u32(unix.NFTA_IMMEDIATE_DREG)
			d, v := parseData(a[unix.NFTA_IMMEDIATE_DATA])
			if v != nil {
				return end(hit{yes, *v})
			}
			regs.put(dreg, known(d))
		case "reject":
			return end(hit{yes, verdict{code: nfDrop}})
		case "masq":
			return e.nat(m, end)
		case "nat":
			if t, _ := a.u32(unix.NFTA_NAT_TYPE); t == 0 { // NFT_NAT_SNAT
				return e.nat(m, end)
			}
			return end(hit{yes, verdict{code: nfAccept}})
		case "redir", "tproxy":
			return end(hit{yes, verdict{code: nfAccept}})
		case "queue":
			return end(hit{yes, verdict{code: nfQueue}})
		case "match":
			t, op := e.xtMatch(a)
			if !and(t, op) {
				return nil
			}
		case "target":
			switch a.str(unix.NFTA_TARGET_NAME) {
			case "LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TCPMSS", "CT", "NOTRACK", "SET", "TRACE", "DSCP", "TOS", "CLASSIFY", "CHECKSUM", "AUDIT":
			case "REJECT":
				return end(hit{yes, verdict{code: nfDrop}})
			case "MASQUERADE", "SNAT", "NETMAP":
				return e.nat(m, end)
			case "DNAT", "REDIRECT":
				return end(hit{yes, verdict{code: nfAccept}})
			default:
				isOpaque = true
				return end(hit{maybe, verdict{code: nfDrop}}, hit{maybe, verdict{code: nfAccept}})
			}
		default:
			// A condition (or statement) this package does not know: never
			// guess, the rule may or may not apply.
			and(maybe, true)
		}
	}
	return nil // no verdict in this rule
}

func (e *evaluator) nat(m tri, end func(...hit) []hit) []hit {
	if e.hook == unix.NF_INET_POST_ROUTING && e.masq != yes {
		e.masq = m
		if e.perhaps > 0 {
			e.masq = maybe
		}
	}
	return end(hit{yes, verdict{code: nfAccept}})
}

func compare(v value, op uint32, d []byte) tri {
	lo, hi := v.bounds()
	order := func(t, f bool) tri {
		switch {
		case t:
			return yes
		case f:
			return no
		}
		return maybe
	}
	switch op {
	case unix.NFT_CMP_EQ:
		return v.equals(d)
	case unix.NFT_CMP_NEQ:
		return v.equals(d).not()
	case unix.NFT_CMP_LT:
		return order(bytes.Compare(hi, d) < 0, bytes.Compare(lo, d) >= 0)
	case unix.NFT_CMP_GTE:
		return order(bytes.Compare(lo, d) >= 0, bytes.Compare(hi, d) < 0)
	case unix.NFT_CMP_LTE:
		return order(bytes.Compare(hi, d) <= 0, bytes.Compare(lo, d) > 0)
	case unix.NFT_CMP_GT:
		return order(bytes.Compare(lo, d) > 0, bytes.Compare(hi, d) <= 0)
	}
	return maybe
}

func ifname(s string) value {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, s)
	return known(b)
}

func ifindex(name string) (int, bool) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, false
	}
	return i.Index, true
}

func hostU32(n uint32) value { return known(binary.NativeEndian.AppendUint32(nil, n)) }

func (e *evaluator) meta(key uint32) value {
	out := e.p.Out
	if e.hook == unix.NF_INET_PRE_ROUTING || e.hook == unix.NF_INET_LOCAL_IN {
		out = ""
	}
	index := func(name string) value {
		if name == "" {
			return hostU32(0)
		}
		if i, ok := e.rs.ifindex(name); ok {
			return hostU32(uint32(i))
		}
		return opaque(4)
	}
	switch key {
	case unix.NFT_META_IIFNAME:
		if e.p.In == "" {
			return open(unix.IFNAMSIZ)
		}
		return ifname(e.p.In)
	case unix.NFT_META_OIFNAME:
		return ifname(out)
	case unix.NFT_META_IIF:
		if e.p.In == "" {
			return open(4)
		}
		return index(e.p.In)
	case unix.NFT_META_OIF:
		return index(out)
	case unix.NFT_META_NFPROTO:
		if e.p.V6 {
			return known([]byte{unix.NFPROTO_IPV6})
		}
		return known([]byte{unix.NFPROTO_IPV4})
	case unix.NFT_META_PROTOCOL:
		if e.p.V6 {
			return known([]byte{0x86, 0xdd})
		}
		return known([]byte{0x08, 0x00})
	case unix.NFT_META_L4PROTO:
		if e.p.Proto == 0 {
			return open(1)
		}
		return known([]byte{e.p.Proto})
	case unix.NFT_META_PKTTYPE:
		return known([]byte{unix.PACKET_HOST})
	}
	return opaque(16)
}

// ctValue: the packet opens a new connection that was not redirected.
func ctValue(key uint32) value {
	switch key {
	case unix.NFT_CT_STATE:
		return hostU32(ctNew)
	case unix.NFT_CT_STATUS:
		return hostU32(0)
	case unix.NFT_CT_DIRECTION:
		return known([]byte{0})
	}
	return opaque(16)
}

const ctNew = 8

func (e *evaluator) fib(a attributes) value {
	res, _ := a.u32(unix.NFTA_FIB_RESULT)
	flags, _ := a.u32(unix.NFTA_FIB_FLAGS)
	switch res {
	case unix.NFT_FIB_RESULT_ADDRTYPE:
		if flags&unix.NFTA_FIB_F_DADDR != 0 && e.p.Out == "" {
			return hostU32(unix.RTN_LOCAL)
		}
		return hostU32(unix.RTN_UNICAST)
	case unix.NFT_FIB_RESULT_OIF, unix.NFT_FIB_RESULT_OIFNAME:
		if flags&unix.NFTA_FIB_F_PRESENT != 0 {
			return known([]byte{1}) // reverse path check: the sender is routable
		}
	}
	return opaque(16)
}

func (e *evaluator) payload(a attributes) value {
	base, _ := a.u32(unix.NFTA_PAYLOAD_BASE)
	off, _ := a.u32(unix.NFTA_PAYLOAD_OFFSET)
	n, _ := a.u32(unix.NFTA_PAYLOAD_LEN)
	if n == 0 || n > 64 {
		return opaque(4)
	}
	var h value
	switch base {
	case unix.NFT_PAYLOAD_NETWORK_HEADER:
		h = e.netHdr
	case unix.NFT_PAYLOAD_TRANSPORT_HEADER:
		h = e.transHdr
	}
	if uint64(off)+uint64(n) > uint64(len(h.data)) {
		return opaque(int(n))
	}
	return value{h.data[off : off+n], h.known[off : off+n], h.opaque[off : off+n]}
}

func bitwise(regs *registers, a attributes) {
	sreg, _ := a.u32(unix.NFTA_BITWISE_SREG)
	dreg, _ := a.u32(unix.NFTA_BITWISE_DREG)
	n, _ := a.u32(unix.NFTA_BITWISE_LEN)
	mask, _ := parseData(a[unix.NFTA_BITWISE_MASK])
	xor, _ := parseData(a[unix.NFTA_BITWISE_XOR])
	v, ok := regs.get(sreg, int(n))
	op, _ := a.u32(0x6) // NFTA_BITWISE_OP, 0 = mask and xor
	if !ok || op != 0 || len(mask) != int(n) || len(xor) != int(n) {
		regs.put(dreg, opaque(min(int(n), 16)))
		return
	}
	out := open(int(n))
	for i := range out.data {
		out.data[i] = v.data[i]&mask[i] ^ xor[i]
		out.known[i] = v.known[i] | ^mask[i]
		out.opaque[i] = v.opaque[i] & mask[i]
	}
	regs.put(dreg, out)
}

func byteorder(regs *registers, a attributes) {
	sreg, _ := a.u32(unix.NFTA_BYTEORDER_SREG)
	dreg, _ := a.u32(unix.NFTA_BYTEORDER_DREG)
	n, _ := a.u32(unix.NFTA_BYTEORDER_LEN)
	size, _ := a.u32(unix.NFTA_BYTEORDER_SIZE)
	v, ok := regs.get(sreg, int(n))
	if !ok || size == 0 || n%size != 0 {
		regs.put(dreg, opaque(min(int(n), 16)))
		return
	}
	out := open(int(n))
	swap := binary.NativeEndian.Uint16([]byte{1, 0}) == 1
	for i := range out.data {
		j := i
		if swap {
			j = i - i%int(size) + int(size) - 1 - i%int(size)
		}
		out.data[i], out.known[i], out.opaque[i] = v.data[j], v.known[j], v.opaque[j]
	}
	regs.put(dreg, out)
}

// lookup tests membership in a set. For a verdict map it returns the
// verdicts instead (an empty, non-nil list = no entry applies).
func (e *evaluator) lookup(c *chain, regs *registers, a attributes) (hs []hit, t tri, isOpaque bool) {
	sreg, _ := a.u32(unix.NFTA_LOOKUP_SREG)
	flags, _ := a.u32(unix.NFTA_LOOKUP_FLAGS)
	dreg, toReg := a.u32(unix.NFTA_LOOKUP_DREG)
	s := e.rs.set(c.key.table, a.str(unix.NFTA_LOOKUP_SET))
	if s == nil || s.concat {
		if toReg && dreg == unix.NFT_REG_VERDICT {
			return []hit{{maybe, verdict{code: nfAccept}}, {maybe, verdict{code: nfDrop}}}, maybe, true
		}
		if toReg {
			regs.put(dreg, opaque(16))
		}
		return nil, maybe, true
	}
	res := no
	verdicts := []hit{}
	var other *verdict
	for _, m := range s.members() {
		if m.catchall {
			other = m.verdict
			if m.verdict == nil {
				res = yes
			}
			continue
		}
		v, ok := regs.get(sreg, len(m.lo))
		if !ok {
			isOpaque, res = true, maybe
			continue
		}
		var mt tri
		if bytes.Equal(m.lo, m.hi) {
			mt = v.equals(m.lo)
		} else {
			mt = v.inRange(m.lo, m.hi)
		}
		if mt == no {
			continue
		}
		if mt == maybe && v.hasOpaque() {
			isOpaque = true
		}
		if mt == yes || res == no {
			res = mt
		}
		if m.verdict != nil {
			verdicts = append(verdicts, hit{mt, *m.verdict})
		}
		if mt == yes {
			break
		}
	}
	if toReg && dreg == unix.NFT_REG_VERDICT {
		if other != nil && res != yes {
			verdicts = append(verdicts, hit{yes, *other})
		}
		return verdicts, res, isOpaque
	}
	if toReg { // data map: the value itself is not followed
		regs.put(dreg, opaque(16))
	}
	if flags&unix.NFT_LOOKUP_F_INV != 0 {
		res = res.not()
	}
	return nil, res, isOpaque
}

type member struct {
	lo, hi   []byte // inclusive
	catchall bool
	verdict  *verdict
}

// members returns the entries as inclusive ranges. The kernel lists an
// interval as a start element and an end element that is no longer in it.
func (s *set) members() []member {
	var out []member
	if !s.interval {
		for _, e := range s.elems {
			out = append(out, member{e.key, e.key, e.catchall, e.verdict})
		}
		return out
	}
	el := make([]element, 0, len(s.elems))
	for _, e := range s.elems {
		if e.catchall {
			out = append(out, member{catchall: true, verdict: e.verdict})
			continue
		}
		el = append(el, e)
	}
	sort.SliceStable(el, func(i, j int) bool {
		if c := bytes.Compare(el[i].key, el[j].key); c != 0 {
			return c < 0
		}
		return el[i].end && !el[j].end
	})
	for i, e := range el {
		if e.end {
			continue
		}
		hi := bytes.Repeat([]byte{0xff}, len(e.key))
		if i+1 < len(el) {
			hi = append([]byte{}, el[i+1].key...)
			for k := len(hi) - 1; k >= 0; k-- { // minus one
				hi[k]--
				if hi[k] != 0xff {
					break
				}
			}
		}
		out = append(out, member{lo: e.key, hi: hi, verdict: e.verdict})
	}
	return out
}

// xtMatch evaluates the iptables extensions that ufw and iptables-nft use
// for ordinary rules.
func (e *evaluator) xtMatch(a attributes) (t tri, isOpaque bool) {
	info := a[unix.NFTA_MATCH_INFO]
	rev, _ := a.u32(unix.NFTA_MATCH_REV)
	u16 := func(off int) uint16 { return binary.NativeEndian.Uint16(info[off:]) }
	port := func(off int, lo, hi uint16, inv bool) tri {
		b := func(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
		v := value{e.transHdr.data[off : off+2], e.transHdr.known[off : off+2], e.transHdr.opaque[off : off+2]}
		r := v.inRange(b(lo), b(hi))
		if inv {
			r = r.not()
		}
		return r
	}
	both := func(x, y tri) tri {
		if x == no || y == no {
			return no
		}
		if x == maybe || y == maybe {
			return maybe
		}
		return yes
	}
	switch a.str(unix.NFTA_MATCH_NAME) {
	case "comment", "limit":
		return yes, false
	case "tcp": // struct xt_tcp
		if len(info) < 12 {
			break
		}
		if info[9] != 0 && 0x02&info[9] != info[10] != (info[11]&0x04 != 0) || info[8] != 0 {
			if info[8] != 0 {
				return maybe, true
			}
			return no, false
		}
		return both(port(0, u16(0), u16(2), info[11]&1 != 0), port(2, u16(4), u16(6), info[11]&2 != 0)), false
	case "udp": // struct xt_udp
		if len(info) < 9 {
			break
		}
		return both(port(0, u16(0), u16(2), info[8]&1 != 0), port(2, u16(4), u16(6), info[8]&2 != 0)), false
	case "multiport": // struct xt_multiport_v1
		if rev != 1 || len(info) < 48 || info[1] > 15 {
			break
		}
		off := 2 // destination port
		switch info[0] {
		case 0:
			off = 0
		case 2: // either
			return maybe, true
		}
		r := no
		for i := 0; i < int(info[1]); i++ {
			lo := u16(2 + 2*i)
			hi := lo
			if info[32+i] != 0 && i+1 < int(info[1]) { // lo:hi takes two entries
				i++
				hi = u16(2 + 2*i)
			}
			if m := port(off, lo, hi, false); m == yes || r == no {
				r = m
			}
			if r == yes {
				break
			}
		}
		if info[47] != 0 {
			r = r.not()
		}
		return r, false
	case "conntrack": // struct xt_conntrack_mtinfo2/3
		const onlyState = 1
		if rev < 2 || len(info) < 152 || u16(146) != onlyState {
			break
		}
		r := no
		if u16(150)&ctNew != 0 {
			r = yes
		}
		if u16(148)&onlyState != 0 {
			r = r.not()
		}
		return r, false
	case "addrtype": // struct xt_addrtype_info_v1
		if rev != 1 || len(info) < 8 {
			break
		}
		flags := binary.NativeEndian.Uint32(info[4:])
		if u16(0) != 0 || flags&^uint32(3) != 0 {
			break
		}
		typ := uint16(1 << unix.RTN_UNICAST)
		if e.p.Out == "" {
			typ = 1 << unix.RTN_LOCAL
		}
		return map[bool]tri{true: yes, false: no}[(u16(2)&typ != 0) != (flags&2 != 0)], false
	}
	return maybe, true
}
