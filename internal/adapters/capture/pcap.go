// Package capture implements PCAP/PCAPNG ingestion, TCP reassembly and
// protocol event extraction for adioe-capscope. Manticore types never leak out
// of this package.
package capture

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// Packet is one captured link-layer frame.
type Packet struct {
	Timestamp time.Time
	LinkType  uint8
	Data      []byte
}

// ParsePCAP parses classic PCAP and PCAPNG files (including mixed-endian
// PCAPNG sections) into packets using default resource limits.
func ParsePCAP(data []byte) ([]Packet, error) {
	return parsePCAPWithLimits(data, DefaultLimits())
}

// ParsePCAPReader reads at most Limits.MaxTotalBytes from r and parses it with
// explicit limits. The byte cap prevents unbounded file ingestion.
func ParsePCAPReader(r io.Reader, limits Limits) ([]Packet, error) {
	limits = limits.normalized()
	limited := io.LimitReader(r, limits.MaxTotalBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("capture: read: %w", err)
	}
	if int64(len(data)) > limits.MaxTotalBytes {
		return nil, &LimitError{Resource: "total bytes", Limit: limits.MaxTotalBytes}
	}
	return parsePCAPWithLimits(data, limits)
}

func parsePCAPWithLimits(data []byte, limits Limits) ([]Packet, error) {
	limits = limits.normalized()
	if int64(len(data)) > limits.MaxTotalBytes {
		return nil, &LimitError{Resource: "total bytes", Limit: limits.MaxTotalBytes}
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("capture: file too short")
	}
	var (
		packets []Packet
		err     error
	)
	switch binary.LittleEndian.Uint32(data[:4]) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		packets, err = parseClassicPCAP(data, limits)
	case 0x0a0d0d0a:
		packets, err = parsePCAPNG(data, limits)
	default:
		// Classic PCAP magic is byte-order dependent; check big-endian view.
		if binary.BigEndian.Uint32(data[:4]) == 0xa1b2c3d4 {
			packets, err = parseClassicPCAP(data, limits)
		} else {
			return nil, fmt.Errorf("capture: unrecognized PCAP/PCAPNG magic")
		}
	}
	if err != nil {
		return nil, err
	}
	if len(packets) > limits.MaxPackets {
		return nil, &LimitError{Resource: "packets", Limit: int64(limits.MaxPackets)}
	}
	return packets, nil
}

func parseClassicPCAP(data []byte, limits Limits) ([]Packet, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("capture: truncated PCAP header")
	}
	magic := binary.LittleEndian.Uint32(data[:4])
	var order binary.ByteOrder = binary.LittleEndian
	nano := false
	switch magic {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xd4c3b2a1:
		order = binary.BigEndian
	case 0xa1b23c4d:
		nano = true
	case 0x4d3cb2a1:
		order = binary.BigEndian
		nano = true
	default:
		return nil, fmt.Errorf("capture: invalid PCAP magic")
	}
	linkType := uint8(order.Uint32(data[20:24]) & 0xff)
	var out []Packet
	for off := 24; off < len(data); {
		if off+16 > len(data) {
			return nil, fmt.Errorf("capture: truncated PCAP record header")
		}
		sec := order.Uint32(data[off : off+4])
		frac := order.Uint32(data[off+4 : off+8])
		incl := order.Uint32(data[off+8 : off+12])
		off += 16
		if uint64(off)+uint64(incl) > uint64(len(data)) {
			return nil, fmt.Errorf("capture: truncated PCAP record data")
		}
		ts := time.Unix(int64(sec), int64(frac))
		if !nano {
			ts = time.Unix(int64(sec), int64(frac)*1000)
		}
		out = append(out, Packet{Timestamp: ts.UTC(), LinkType: linkType, Data: append([]byte(nil), data[off:off+int(incl)]...)})
		if len(out) > limits.MaxPackets {
			return nil, &LimitError{Resource: "packets", Limit: int64(limits.MaxPackets)}
		}
		off += int(incl)
	}
	return out, nil
}

func parsePCAPNG(data []byte, limits Limits) ([]Packet, error) {
	var out []Packet
	var order binary.ByteOrder = binary.LittleEndian
	var interfaces []pcapngInterface
	for off := 0; off < len(data); {
		if off+12 > len(data) {
			return nil, fmt.Errorf("capture: truncated PCAPNG block header")
		}
		rawType := binary.LittleEndian.Uint32(data[off : off+4])
		blockType := rawType
		if rawType != 0x0a0d0d0a {
			blockType = order.Uint32(data[off : off+4])
		}
		if blockType == 0x0a0d0d0a {
			// Section Header Block determines byte order from the byte-order magic.
			if off+16 > len(data) {
				return nil, fmt.Errorf("capture: truncated PCAPNG section header")
			}
			magic := binary.LittleEndian.Uint32(data[off+8 : off+12])
			switch magic {
			case 0x1a2b3c4d:
				order = binary.LittleEndian
			case 0x4d3c2b1a:
				order = binary.BigEndian
			default:
				return nil, fmt.Errorf("capture: invalid PCAPNG byte-order magic")
			}
			interfaces = nil
		}
		blockLen := int(order.Uint32(data[off+4 : off+8]))
		if blockLen < 12 || blockLen%4 != 0 || off+blockLen > len(data) {
			return nil, fmt.Errorf("capture: invalid PCAPNG block length")
		}
		body := data[off+8 : off+blockLen-4]
		switch blockType {
		case 0x00000001: // Interface Description Block
			if len(body) < 8 {
				return nil, fmt.Errorf("capture: truncated PCAPNG IDB")
			}
			interfaces = append(interfaces, pcapngInterface{LinkType: uint8(order.Uint16(body[0:2]) & 0xff), SnapLen: order.Uint32(body[4:8])})
		case 0x00000006: // Enhanced Packet Block
			if len(body) < 20 {
				return nil, fmt.Errorf("capture: truncated PCAPNG EPB")
			}
			ifaceID := order.Uint32(body[0:4])
			hi, lo := order.Uint32(body[4:8]), order.Uint32(body[8:12])
			captured := order.Uint32(body[12:16])
			if uint64(20)+uint64(captured) > uint64(len(body)) {
				return nil, fmt.Errorf("capture: truncated PCAPNG packet data")
			}
			link := uint8(1)
			if int(ifaceID) < len(interfaces) {
				link = interfaces[ifaceID].LinkType
			}
			out = append(out, Packet{Timestamp: pcapngTimestamp(hi, lo), LinkType: link, Data: append([]byte(nil), body[20:20+int(captured)]...)})
			if len(out) > limits.MaxPackets {
				return nil, &LimitError{Resource: "packets", Limit: int64(limits.MaxPackets)}
			}
		case 0x00000003: // Simple Packet Block
			if len(body) < 4 || len(interfaces) == 0 {
				return nil, fmt.Errorf("capture: invalid PCAPNG SPB")
			}
			original := order.Uint32(body[0:4])
			captured := original
			if max := interfaces[0].SnapLen; max > 0 && captured > max {
				captured = max
			}
			if 4+int(captured) > len(body) {
				return nil, fmt.Errorf("capture: truncated PCAPNG SPB data")
			}
			out = append(out, Packet{Timestamp: time.Time{}, LinkType: interfaces[0].LinkType, Data: append([]byte(nil), body[4:4+int(captured)]...)})
			if len(out) > limits.MaxPackets {
				return nil, &LimitError{Resource: "packets", Limit: int64(limits.MaxPackets)}
			}
		}
		off += blockLen
	}
	return out, nil
}

type pcapngInterface struct {
	LinkType uint8
	SnapLen  uint32
}

func pcapngTimestamp(hi, lo uint32) time.Time {
	// The common PCAPNG if_tsoffset is zero; units are microseconds by
	// default. The section's if_tsresol option is not interpreted here.
	micros := uint64(hi)<<32 | uint64(lo)
	return time.Unix(int64(micros/1_000_000), int64(micros%1_000_000)*1000).UTC()
}
