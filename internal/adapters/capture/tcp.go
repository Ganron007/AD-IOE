package capture

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"time"
)

// Stream is one reassembled TCP connection.
type Stream struct {
	Key            string
	Client         Endpoint
	Server         Endpoint
	ClientToServer []byte
	ServerToClient []byte
	// Segment metadata preserves capture timestamps for protocol events without
	// allocating one timestamp per reassembled byte.
	ClientToServerSegments []StreamSegment
	ServerToClientSegments []StreamSegment
	FirstSeen              time.Time
	LastSeen               time.Time
	Gaps                   int
}

// StreamSegment identifies the capture time and reassembled offset of a TCP
// payload segment.
type StreamSegment struct {
	Offset    int64
	Length    int
	Timestamp time.Time
}

// Endpoint is an IP/port pair.
type Endpoint struct {
	IP   string
	Port uint16
}

func (e Endpoint) String() string { return e.IP + ":" + fmt.Sprint(e.Port) }

// Datagram is one captured UDP message.
type Datagram struct {
	Timestamp time.Time
	Source    Endpoint
	Dest      Endpoint
	Data      []byte
}

type tcpSegment struct {
	seq   uint32
	data  []byte
	stamp time.Time
}

// Reassemble parses link/network/transport headers and reassembles TCP flows
// using default resource limits.
func Reassemble(packets []Packet) ([]Stream, []Datagram, error) {
	return ReassembleWithLimits(packets, DefaultLimits())
}

// ReassembleWithLimits reassembles packets with explicit resource budgets.
func ReassembleWithLimits(packets []Packet, limits Limits) ([]Stream, []Datagram, error) {
	limits = limits.normalized()
	if len(packets) > limits.MaxPackets {
		return nil, nil, &LimitError{Resource: "packets", Limit: int64(limits.MaxPackets)}
	}
	type flow struct {
		client, server Endpoint
		segments       [2][]tcpSegment
		first, last    time.Time
		gaps           int
	}
	flows := map[string]*flow{}
	var datagrams []Datagram
	for _, p := range packets {
		frame, err := decodeIPPacket(p)
		if err != nil {
			continue
		}
		if frame.protocol == 6 {
			if len(frame.payload) < 20 {
				continue
			}
			sport := binary.BigEndian.Uint16(frame.payload[0:2])
			dport := binary.BigEndian.Uint16(frame.payload[2:4])
			seq := binary.BigEndian.Uint32(frame.payload[4:8])
			headerLen := int(frame.payload[12]>>4) * 4
			if headerLen < 20 || headerLen > len(frame.payload) {
				continue
			}
			payload := frame.payload[headerLen:]
			src := Endpoint{IP: frame.src, Port: sport}
			dst := Endpoint{IP: frame.dst, Port: dport}
			key := canonicalFlowKey(src, dst)
			f := flows[key]
			if f == nil {
				if len(flows)+1 > limits.MaxFlows {
					return nil, nil, &LimitError{Resource: "flows", Limit: int64(limits.MaxFlows)}
				}
				f = &flow{client: src, server: dst, first: p.Timestamp, last: p.Timestamp}
				flows[key] = f
			}
			dir := 0
			if src != f.client {
				dir = 1
			}
			f.segments[dir] = append(f.segments[dir], tcpSegment{seq: seq, data: append([]byte(nil), payload...), stamp: p.Timestamp})
			if p.Timestamp.After(f.last) {
				f.last = p.Timestamp
			}
		} else if frame.protocol == 17 {
			if len(frame.payload) < 8 {
				continue
			}
			sport := binary.BigEndian.Uint16(frame.payload[0:2])
			dport := binary.BigEndian.Uint16(frame.payload[2:4])
			datagrams = append(datagrams, Datagram{
				Timestamp: p.Timestamp, Source: Endpoint{IP: frame.src, Port: sport}, Dest: Endpoint{IP: frame.dst, Port: dport},
				Data: append([]byte(nil), frame.payload[8:]...),
			})
		}
	}
	keys := make([]string, 0, len(flows))
	for k := range flows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Stream, 0, len(keys))
	var reassembledBytes int64
	for _, key := range keys {
		f := flows[key]
		c2s, c2sTimes, gaps1, err := joinSegmentsTimed(f.segments[0], limits.MaxStreamBytes, limits.MaxReassembledBytes, reassembledBytes)
		if err != nil {
			return nil, nil, err
		}
		reassembledBytes += int64(len(c2s))
		s2c, s2cTimes, gaps2, err := joinSegmentsTimed(f.segments[1], limits.MaxStreamBytes, limits.MaxReassembledBytes, reassembledBytes)
		if err != nil {
			return nil, nil, err
		}
		reassembledBytes += int64(len(s2c))
		out = append(out, Stream{Key: key, Client: f.client, Server: f.server, ClientToServer: c2s, ServerToClient: s2c, ClientToServerSegments: c2sTimes, ServerToClientSegments: s2cTimes, FirstSeen: f.first, LastSeen: f.last, Gaps: f.gaps + gaps1 + gaps2})
	}
	sort.Slice(datagrams, func(i, j int) bool { return datagrams[i].Timestamp.Before(datagrams[j].Timestamp) })
	return out, datagrams, nil
}

func joinSegments(segments []tcpSegment, maxStreamBytes int, maxReassembledBytes int64, reassembledUsed int64) ([]byte, int, error) {
	out, _, gaps, err := joinSegmentsTimed(segments, maxStreamBytes, maxReassembledBytes, reassembledUsed)
	return out, gaps, err
}

func joinSegmentsTimed(segments []tcpSegment, maxStreamBytes int, maxReassembledBytes int64, reassembledUsed int64) ([]byte, []StreamSegment, int, error) {
	if len(segments) == 0 {
		return nil, nil, 0, nil
	}
	sort.Slice(segments, func(i, j int) bool { return int32(segments[i].seq-segments[j].seq) < 0 })
	start := segments[0].seq
	// Offsets are computed with modular 32-bit arithmetic relative to start so
	// sequence wraparound (0xffffffff→0x00000000) reassembles correctly.
	type segmentOffset struct {
		seg tcpSegment
		lo  int64
		hi  int64
	}
	offsetSegments := make([]segmentOffset, 0, len(segments))
	var size int64
	for _, s := range segments {
		if len(s.data) == 0 {
			continue
		}
		delta := int64(int32(s.seq - start))
		if delta < 0 {
			return nil, nil, len(segments), fmt.Errorf("capture: TCP sequence span overflow")
		}
		hi := delta + int64(len(s.data))
		if hi > size {
			size = hi
		}
		offsetSegments = append(offsetSegments, segmentOffset{seg: s, lo: delta, hi: hi})
	}
	if size > int64(maxStreamBytes) {
		return nil, nil, len(segments), &LimitError{Resource: "stream bytes", Limit: int64(maxStreamBytes)}
	}
	if maxReassembledBytes > 0 && (size > maxReassembledBytes || reassembledUsed > maxReassembledBytes-size) {
		return nil, nil, len(segments), &LimitError{Resource: "reassembled bytes", Limit: maxReassembledBytes}
	}
	type interval struct{ lo, hi int64 }
	intervals := make([]interval, 0, len(offsetSegments))
	for _, os := range offsetSegments {
		lo, hi := os.lo, os.hi
		if hi > size {
			hi = size
		}
		if lo < hi {
			intervals = append(intervals, interval{lo, hi})
		}
	}
	sort.Slice(intervals, func(i, j int) bool {
		if intervals[i].lo != intervals[j].lo {
			return intervals[i].lo < intervals[j].lo
		}
		return intervals[i].hi < intervals[j].hi
	})
	merged := intervals[:0]
	for _, iv := range intervals {
		if len(merged) == 0 || iv.lo > merged[len(merged)-1].hi {
			merged = append(merged, iv)
			continue
		}
		if iv.hi > merged[len(merged)-1].hi {
			merged[len(merged)-1].hi = iv.hi
		}
	}
	covered := int64(0)
	for _, iv := range merged {
		covered += iv.hi - iv.lo
	}
	out := make([]byte, int(size))
	timed := make([]StreamSegment, 0, len(offsetSegments))
	for _, os := range offsetSegments {
		lo := os.lo
		if lo >= size {
			continue
		}
		timed = append(timed, StreamSegment{Offset: lo, Length: len(os.seg.data), Timestamp: os.seg.stamp})
		copy(out[lo:], os.seg.data[:min(int64(len(os.seg.data)), size-lo)])
	}
	gaps := int(size - covered)
	return out, timed, gaps, nil
}

func (s Stream) timestampAt(segments []StreamSegment, offset int) time.Time {
	var found time.Time
	for _, seg := range segments {
		if offset < int(seg.Offset) || offset >= int(seg.Offset)+seg.Length {
			continue
		}
		if found.IsZero() || seg.Timestamp.Before(found) {
			found = seg.Timestamp
		}
	}
	if found.IsZero() {
		return s.FirstSeen
	}
	return found
}

func (s tcpSegment) end() uint32 { return s.seq + uint32(len(s.data)) }

func canonicalFlowKey(a, b Endpoint) string {
	as, bs := a.String(), b.String()
	if as < bs {
		return as + "->" + bs
	}
	return bs + "->" + as
}

type ipFrame struct {
	src, dst string
	protocol uint8
	payload  []byte
}

func decodeIPPacket(p Packet) (ipFrame, error) {
	var out ipFrame
	data := p.Data
	switch p.LinkType {
	case 1: // Ethernet
		if len(data) < 14 {
			return out, fmt.Errorf("short ethernet")
		}
		offset := 14
		etype := binary.BigEndian.Uint16(data[12:14])
		for etype == 0x8100 || etype == 0x88a8 {
			if len(data) < offset+4 {
				return out, fmt.Errorf("short vlan")
			}
			etype = binary.BigEndian.Uint16(data[offset+2 : offset+4])
			offset += 4
		}
		data = data[offset:]
	case 101: // Raw IP
	case 113: // Linux cooked v1
		if len(data) < 16 {
			return out, fmt.Errorf("short sll")
		}
		etype := binary.BigEndian.Uint16(data[14:16])
		data = data[16:]
		if etype != 0x0800 && etype != 0x86dd {
			return out, fmt.Errorf("non-ip sll")
		}
	default:
		return out, fmt.Errorf("unsupported link type %d", p.LinkType)
	}
	if len(data) == 0 {
		return out, fmt.Errorf("empty ip packet")
	}
	version := data[0] >> 4
	switch version {
	case 4:
		if len(data) < 20 {
			return out, fmt.Errorf("short ipv4")
		}
		headerLen := int(data[0]&0x0f) * 4
		if headerLen < 20 || headerLen > len(data) {
			return out, fmt.Errorf("bad ipv4 header")
		}
		out.src = net.IP(data[12:16]).String()
		out.dst = net.IP(data[16:20]).String()
		out.protocol = data[9]
		out.payload = data[headerLen:]
	case 6:
		if len(data) < 40 {
			return out, fmt.Errorf("short ipv6")
		}
		out.src = net.IP(data[8:24]).String()
		out.dst = net.IP(data[24:40]).String()
		next := data[6]
		offset := 40
		for next == 0 || next == 43 || next == 60 {
			if len(data) < offset+2 {
				return out, fmt.Errorf("short ipv6 extension")
			}
			next = data[offset]
			extLen := int(data[offset+1]+1) * 8
			if extLen < 8 || offset+extLen > len(data) {
				return out, fmt.Errorf("bad ipv6 extension")
			}
			offset += extLen
		}
		out.protocol = next
		out.payload = data[offset:]
	default:
		return out, fmt.Errorf("unsupported ip version %d", version)
	}
	return out, nil
}
