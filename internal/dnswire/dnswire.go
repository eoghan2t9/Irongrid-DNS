// Package dnswire converts between a DNS message's wire bytes and dns.Msg.Data.
//
// Data carries the two-octet length that precedes a message on a stream
// (RFC 1035 section 4.2.2) in front of the message itself. Datagrams, DoH
// bodies, cache entries and QUIC frames want the message alone.
package dnswire

import (
	"encoding/binary"

	"codeberg.org/miekg/dns"
)

// Bytes returns m's packed message without the length prefix. It is nil when m
// has not been packed. The result aliases m.Data.
func Bytes(m *dns.Msg) []byte {
	if len(m.Data) < dns.MsgPrefixSize {
		return nil
	}
	return m.Data[dns.MsgPrefixSize:]
}

// Frame returns a copy of msg with its length prefix in front, the layout
// dns.Msg.Data has.
func Frame(msg []byte) []byte {
	out := make([]byte, dns.MsgPrefixSize+len(msg))
	SetLen(out, len(msg))
	copy(out[dns.MsgPrefixSize:], msg)
	return out
}

// SetLen writes the length of the message into the prefix of data.
func SetLen(data []byte, n int) {
	binary.BigEndian.PutUint16(data, uint16(n)) //nolint:gosec // G115: a DNS message is at most 65535 octets
}

// NewMsg returns a message ready to Unpack from a copy of msg.
func NewMsg(msg []byte) *dns.Msg { return &dns.Msg{Data: Frame(msg)} }
