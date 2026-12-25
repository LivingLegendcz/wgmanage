// Package fwcheck reads the server's nftables rules and answers questions
// about WireGuard traffic only: may this packet of the tunnel pass?
//
// It never changes the firewall and never hands out rules: callers get
// verdicts for the packets they ask about, so rules of other services stay
// out of the API, the UI and the logs by construction.
//
// Reading needs CAP_NET_ADMIN, which the service already has for WireGuard.
// firewalld, ufw and iptables-nft all end up in nftables; rules of the old
// iptables-legacy do not (see LegacyIPTables).
package fwcheck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// ErrUnavailable is returned when the rules cannot be read (no permission,
// no nftables in the kernel).
var ErrUnavailable = errors.New("firewall rules cannot be read")

// message is one netfilter netlink answer: the address family from its
// header and its attributes.
type message struct {
	Family byte
	Data   []byte
}

// source answers nftables dump requests. The kernel in production, recorded
// answers in tests.
type source interface {
	dump(msgType uint16, family byte, attrs []byte) ([]message, error)
}

// kernelSource talks to the kernel over netlink.
type kernelSource struct{ c *netlink.Conn }

func (k kernelSource) dump(msgType uint16, family byte, attrs []byte) ([]message, error) {
	req := netlink.Message{
		Header: netlink.Header{
			Type:  netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | msgType),
			Flags: netlink.Request | netlink.Dump,
		},
		Data: append([]byte{family, unix.NFNETLINK_V0, 0, 0}, attrs...),
	}
	// The kernel marks a dump during which the rules changed; ask again.
	for try := 0; try < 5; try++ {
		msgs, err := k.c.Execute(req)
		if err != nil {
			return nil, err
		}
		out := make([]message, 0, len(msgs))
		interrupted := false
		for _, m := range msgs {
			interrupted = interrupted || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0
			if len(m.Data) >= 4 {
				out = append(out, message{Family: m.Data[0], Data: m.Data[4:]})
			}
		}
		if !interrupted {
			return out, nil
		}
	}
	return nil, errors.New("rules keep changing")
}

// attributes is a decoded netlink attribute list (type → raw value).
type attributes map[uint16][]byte

func parseAttrs(b []byte) (attributes, error) {
	list, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil, err
	}
	out := make(attributes, len(list))
	for _, a := range list {
		out[a.Type&^(netlink.Nested|netlink.NetByteOrder)] = a.Data
	}
	return out, nil
}

func (a attributes) str(t uint16) string { return strings.TrimRight(string(a[t]), "\x00") }

// u32 reads a big-endian number (nftables sends all its numbers that way).
func (a attributes) u32(t uint16) (uint32, bool) {
	if v := a[t]; len(v) == 4 {
		return binary.BigEndian.Uint32(v), true
	}
	return 0, false
}

type tableKey struct {
	family byte
	name   string
}
type chainKey struct {
	table tableKey
	name  string
}
type setKey = chainKey

type chain struct {
	key  chainKey
	base bool   // attached to a hook
	hook uint32 // NF_INET_*
	typ  string // filter, nat, route
	drop bool   // policy drop
	rule []rule
}

type rule []expression

// expression is one step of a rule. Data is nil for those without data.
type expression struct {
	name string
	data attributes
}

type set struct {
	interval, isMap, concat bool
	elems                   []element
}

type element struct {
	key      []byte
	end      bool // marks the end of an interval, not a member
	catchall bool
	verdict  *verdict
}

// Ruleset is a snapshot of the chains and rules. Sets are read on first use:
// block lists can have many thousands of entries nobody asks about.
type Ruleset struct {
	src    source
	close  func() error
	chains map[chainKey]*chain
	bases  []*chain
	sets   map[setKey]*set // nil value = could not be read
	// LegacyIPTables: rules of iptables-legacy are active as well. They
	// cannot be read this way, so "allowed" is not certain.
	LegacyIPTables bool
	ifindex        func(name string) (int, bool)
}

// Read takes a snapshot of the kernel's rules. Close it after use.
func Read() (*Ruleset, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	rs, err := load(kernelSource{c})
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	rs.close = c.Close
	rs.LegacyIPTables = legacyIPTables()
	return rs, nil
}

// Close releases the netlink socket.
func (rs *Ruleset) Close() {
	if rs.close != nil {
		rs.close()
	}
}

// legacyIPTables reports whether a filter table of iptables-legacy exists:
// its kernel module is loaded only when somebody uses it.
func legacyIPTables() bool {
	b, err := os.ReadFile("/proc/modules")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "iptable_filter ") || strings.HasPrefix(l, "ip6table_filter ") {
			return true
		}
	}
	return false
}

func load(src source) (*Ruleset, error) {
	rs := &Ruleset{src: src, chains: map[chainKey]*chain{}, sets: map[setKey]*set{}, ifindex: ifindex}
	msgs, err := src.dump(unix.NFT_MSG_GETCHAIN, unix.AF_UNSPEC, nil)
	if err != nil {
		return nil, fmt.Errorf("list chains: %w", err)
	}
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, fmt.Errorf("parse chain: %w", err)
		}
		c := &chain{key: chainKey{tableKey{m.Family, a.str(unix.NFTA_CHAIN_TABLE)}, a.str(unix.NFTA_CHAIN_NAME)}, typ: a.str(unix.NFTA_CHAIN_TYPE)}
		if h := a[unix.NFTA_CHAIN_HOOK]; h != nil {
			ha, err := parseAttrs(h)
			if err != nil {
				return nil, fmt.Errorf("parse chain hook: %w", err)
			}
			c.base = true
			c.hook, _ = ha.u32(unix.NFTA_HOOK_HOOKNUM)
			p, ok := a.u32(unix.NFTA_CHAIN_POLICY)
			c.drop = ok && p == nfDrop
			rs.bases = append(rs.bases, c)
		}
		rs.chains[c.key] = c
	}
	msgs, err = src.dump(unix.NFT_MSG_GETRULE, unix.AF_UNSPEC, nil)
	if err != nil {
		return nil, fmt.Errorf("list rules: %w", err)
	}
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, fmt.Errorf("parse rule: %w", err)
		}
		c := rs.chains[chainKey{tableKey{m.Family, a.str(unix.NFTA_RULE_TABLE)}, a.str(unix.NFTA_RULE_CHAIN)}]
		if c == nil {
			continue // added after the chains were listed
		}
		r, err := parseRule(a[unix.NFTA_RULE_EXPRESSIONS])
		if err != nil {
			return nil, fmt.Errorf("parse rule: %w", err)
		}
		c.rule = append(c.rule, r)
	}
	return rs, nil
}

func parseRule(b []byte) (rule, error) {
	list, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil, err
	}
	out := make(rule, 0, len(list))
	for _, l := range list {
		a, err := parseAttrs(l.Data)
		if err != nil {
			return nil, err
		}
		e := expression{name: a.str(unix.NFTA_EXPR_NAME)}
		if d := a[unix.NFTA_EXPR_DATA]; d != nil {
			if e.data, err = parseAttrs(d); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// set returns the elements of a set, or nil when they cannot be read.
func (rs *Ruleset) set(t tableKey, name string) *set {
	k := setKey{t, name}
	if s, ok := rs.sets[k]; ok {
		return s
	}
	s, err := rs.readSet(t, name)
	if err != nil {
		s = nil
	}
	rs.sets[k] = s
	return s
}

func (rs *Ruleset) readSet(t tableKey, name string) (*set, error) {
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_TABLE, Data: append([]byte(t.name), 0)},
	})
	if err != nil {
		return nil, err
	}
	msgs, err := rs.src.dump(unix.NFT_MSG_GETSET, t.family, attrs)
	if err != nil {
		return nil, err
	}
	var s *set
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, err
		}
		if a.str(unix.NFTA_SET_NAME) != name || a.str(unix.NFTA_SET_TABLE) != t.name {
			continue
		}
		f, _ := a.u32(unix.NFTA_SET_FLAGS)
		s = &set{interval: f&unix.NFT_SET_INTERVAL != 0, isMap: f&unix.NFT_SET_MAP != 0}
	}
	if s == nil {
		return nil, errors.New("set not found")
	}
	attrs, err = netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_ELEM_LIST_TABLE, Data: append([]byte(t.name), 0)},
		{Type: unix.NFTA_SET_ELEM_LIST_SET, Data: append([]byte(name), 0)},
	})
	if err != nil {
		return nil, err
	}
	if msgs, err = rs.src.dump(unix.NFT_MSG_GETSETELEM, t.family, attrs); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		a, err := parseAttrs(m.Data)
		if err != nil {
			return nil, err
		}
		list, err := netlink.UnmarshalAttributes(a[unix.NFTA_SET_ELEM_LIST_ELEMENTS])
		if err != nil {
			return nil, err
		}
		for _, l := range list {
			ea, err := parseAttrs(l.Data)
			if err != nil {
				return nil, err
			}
			const (
				attrKeyEnd   = 0xa // NFTA_SET_ELEM_KEY_END
				flagCatchall = 0x2 // NFT_SET_ELEM_CATCHALL
			)
			flags, _ := ea.u32(unix.NFTA_SET_ELEM_FLAGS)
			e := element{end: flags&unix.NFT_SET_ELEM_INTERVAL_END != 0, catchall: flags&flagCatchall != 0}
			e.key, _ = parseData(ea[unix.NFTA_SET_ELEM_KEY])
			_, e.verdict = parseData(ea[unix.NFTA_SET_ELEM_DATA])
			s.concat = s.concat || ea[attrKeyEnd] != nil
			s.elems = append(s.elems, e)
		}
	}
	return s, nil
}

// parseData decodes NFTA_DATA_*: either a value or a verdict.
func parseData(b []byte) ([]byte, *verdict) {
	if b == nil {
		return nil, nil
	}
	a, err := parseAttrs(b)
	if err != nil {
		return nil, nil
	}
	if v := a[unix.NFTA_DATA_VERDICT]; v != nil {
		va, err := parseAttrs(v)
		if err != nil {
			return nil, nil
		}
		code, ok := va.u32(unix.NFTA_VERDICT_CODE)
		if !ok {
			return nil, nil
		}
		return nil, &verdict{code: int32(code), chain: va.str(unix.NFTA_VERDICT_CHAIN)}
	}
	return a[unix.NFTA_DATA_VALUE], nil
}
