package capture

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/messages"
	llmnrmessage "github.com/TheManticoreProject/Manticore/network/llmnr/message"
	"github.com/TheManticoreProject/Manticore/network/netbios/nbns"
	"github.com/TheManticoreProject/Manticore/windows/guid"
)

// Event is one normalized protocol observation.
type Event struct {
	Timestamp time.Time      `json:"timestamp"`
	Protocol  string         `json:"protocol"`
	Type      string         `json:"type"`
	Source    string         `json:"source"`
	Dest      string         `json:"dest"`
	StreamKey string         `json:"stream_key,omitempty"`
	Summary   string         `json:"summary"`
	Data      map[string]any `json:"data,omitempty"`
}

// AnalyzeFile parses a capture file and returns reassembled streams and events
// using default resource limits.
func AnalyzeFile(path string) ([]Stream, []Event, error) {
	return AnalyzeFileWithLimits(path, DefaultLimits())
}

// AnalyzeFileWithLimits parses a capture file with explicit resource limits.
func AnalyzeFileWithLimits(path string, limits Limits) ([]Stream, []Event, error) {
	limits = limits.normalized()
	info, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Size() > limits.MaxTotalBytes {
		return nil, nil, &LimitError{Resource: "total bytes", Limit: limits.MaxTotalBytes}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	packets, err := ParsePCAPReader(f, limits)
	if err != nil {
		return nil, nil, err
	}
	streams, datagrams, err := ReassembleWithLimits(packets, limits)
	if err != nil {
		return nil, nil, err
	}
	events, err := AnalyzeWithLimits(streams, datagrams, limits)
	if err != nil {
		return nil, nil, err
	}
	return streams, events, nil
}

// Analyze extracts protocol events from reassembled streams and UDP datagrams
// using default event limits.
func Analyze(streams []Stream, datagrams []Datagram) ([]Event, error) {
	return AnalyzeWithLimits(streams, datagrams, DefaultLimits())
}

// AnalyzeWithLimits extracts protocol events with an explicit event budget.
func AnalyzeWithLimits(streams []Stream, datagrams []Datagram, limits Limits) ([]Event, error) {
	limits = limits.normalized()
	var out []Event
	for _, s := range streams {
		out = append(out, analyzeStreamPayload(s, s.ClientToServer, s.ClientToServerSegments, s.Client, s.Server)...)
		out = append(out, analyzeStreamPayload(s, s.ServerToClient, s.ServerToClientSegments, s.Server, s.Client)...)
		if len(out) > limits.MaxEvents {
			return nil, &LimitError{Resource: "events", Limit: int64(limits.MaxEvents)}
		}
	}
	for _, d := range datagrams {
		out = append(out, analyzeDatagram(d)...)
		if len(out) > limits.MaxEvents {
			return nil, &LimitError{Resource: "events", Limit: int64(limits.MaxEvents)}
		}
	}
	sortEvents(out)
	annotateDCEInterfaces(out)
	return out, nil
}

func annotateDCEInterfaces(events []Event) {
	byStream := map[string]string{}
	for i := range events {
		e := &events[i]
		if e.Protocol != "dcerpc" {
			continue
		}
		if uuid, _ := e.Data["interface_uuid"].(string); uuid != "" {
			byStream[e.StreamKey] = uuid
			continue
		}
		if uuid := byStream[e.StreamKey]; uuid != "" {
			if e.Data == nil {
				e.Data = map[string]any{}
			}
			e.Data["interface_uuid"] = uuid
		}
	}
}

func analyzeStreamPayload(s Stream, payload []byte, segments []StreamSegment, src, dst Endpoint) []Event {
	if len(payload) == 0 {
		return nil
	}
	var out []Event
	add := func(offset int, protocol, typ, summary string, data map[string]any) {
		out = append(out, Event{Timestamp: s.timestampAt(segments, offset), Protocol: protocol, Type: typ, Source: src.String(), Dest: dst.String(), StreamKey: s.Key, Summary: summary, Data: data})
	}
	for off := 0; off+4 <= len(payload); off++ {
		if payload[off] == 0xfe && string(payload[off:off+4]) == "\xfeSMB" {
			if event, ok := parseSMB2(payload[off:]); ok {
				add(off, "smb2", event.typ, event.summary, event.data)
				off += 63
				continue
			}
		}
		if payload[off] == 0xff && string(payload[off:off+4]) == "\xffSMB" {
			if len(payload)-off >= 32 {
				add(off, "smb", "command", fmt.Sprintf("SMB1 command 0x%02x", payload[off+4]), map[string]any{"command": payload[off+4], "status": binary.LittleEndian.Uint32(payload[off+5 : off+9])})
				off += 31
				continue
			}
		}
		if payload[off] == 5 && off+16 <= len(payload) {
			if event, ok := parseDCE(payload[off:]); ok {
				add(off, "dcerpc", event.typ, event.summary, event.data)
				off += 15
				continue
			}
		}
	}
	for off := 0; off+8 <= len(payload); off++ {
		if string(payload[off:off+8]) == "NTLMSSP\x00" {
			if len(payload)-off >= 12 {
				msgType := binary.LittleEndian.Uint32(payload[off+8 : off+12])
				typ := map[uint32]string{1: "negotiate", 2: "challenge", 3: "authenticate"}[msgType]
				if typ != "" {
					add(off, "ntlm", typ, "NTLM "+typ, map[string]any{"message_type": msgType})
					off += 11
					continue
				}
			}
		}
	}
	if src.Port == 88 || dst.Port == 88 || src.Port == 464 || dst.Port == 464 {
		for off := 0; off < len(payload); {
			switch payload[off] {
			case 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x74, 0x75, 0x7e:
				if event, consumed, ok := parseKerberos(payload[off:]); ok {
					add(off, "kerberos", event.typ, event.summary, event.data)
					if consumed <= 0 {
						consumed = 1
					}
					off += consumed
					continue
				}
			}
			off++
		}
	}
	return out
}

func analyzeDatagram(d Datagram) []Event {
	if d.Source.Port == 5355 || d.Dest.Port == 5355 {
		var msg llmnrmessage.Message
		if _, err := msg.Unmarshal(d.Data); err == nil {
			data := map[string]any{"transaction_id": msg.Header.Identifier, "questions": len(msg.Questions), "answers": len(msg.Answers)}
			summary := "LLMNR response"
			if len(msg.Questions) > 0 {
				summary = "LLMNR query for " + string(msg.Questions[0].Name)
				data["name"] = string(msg.Questions[0].Name)
			}
			return []Event{{Timestamp: d.Timestamp, Protocol: "llmnr", Type: "message", Source: d.Source.String(), Dest: d.Dest.String(), Summary: summary, Data: data}}
		}
	}
	if d.Source.Port == 137 || d.Dest.Port == 137 {
		var packet nbns.NBNSPacket
		if _, err := packet.Unmarshal(d.Data); err == nil {
			data := map[string]any{"transaction_id": packet.Header.TransactionID, "flags": packet.Header.Flags, "questions": packet.Header.Questions, "answers": packet.Header.Answers}
			summary := "NBNS message"
			if len(packet.Questions) > 0 {
				name := ""
				if packet.Questions[0].Name != nil {
					name = packet.Questions[0].Name.Name
				}
				summary = "NBNS query for " + name
				data["name"] = name
			}
			return []Event{{Timestamp: d.Timestamp, Protocol: "nbns", Type: "message", Source: d.Source.String(), Dest: d.Dest.String(), Summary: summary, Data: data}}
		}
	}
	return nil
}

type parsedEvent struct {
	typ, summary string
	data         map[string]any
}

func parseSMB2(data []byte) (parsedEvent, bool) {
	if len(data) < 64 {
		return parsedEvent{}, false
	}
	command := binary.LittleEndian.Uint16(data[12:14])
	status := binary.LittleEndian.Uint32(data[8:12])
	names := map[uint16]string{
		0: "negotiate", 1: "session_setup", 2: "logoff", 3: "tree_connect", 4: "tree_disconnect",
		5: "create", 6: "close", 7: "flush", 8: "read", 9: "write", 10: "lock", 11: "ioctl",
		12: "cancel", 13: "echo", 14: "query_directory", 15: "change_notify", 16: "query_info", 17: "set_info",
	}
	typ := names[command]
	if typ == "" {
		typ = fmt.Sprintf("command_%d", command)
	}
	return parsedEvent{typ: typ, summary: fmt.Sprintf("SMB2 %s status=0x%08x", typ, status), data: map[string]any{"command": command, "status": status, "message_id": binary.LittleEndian.Uint64(data[24:32]), "session_id": binary.LittleEndian.Uint64(data[40:48])}}, true
}

func parseDCE(data []byte) (parsedEvent, bool) {
	if len(data) < 16 {
		return parsedEvent{}, false
	}
	fragLen := int(binary.LittleEndian.Uint16(data[8:10]))
	if fragLen < 16 || fragLen > len(data) {
		return parsedEvent{}, false
	}
	ptype := data[2]
	types := map[byte]string{0: "request", 1: "response", 2: "fault", 11: "bind", 12: "bind_ack", 13: "bind_nak", 14: "alter_context", 15: "alter_context_resp"}
	typ := types[ptype]
	if typ == "" {
		typ = fmt.Sprintf("ptype_%d", ptype)
	}
	callID := binary.LittleEndian.Uint32(data[12:16])
	dataMap := map[string]any{"ptype": ptype, "call_id": callID, "fragment_length": fragLen}
	if ptype == 11 && len(data) >= 52 {
		var g guid.GUID
		g.FromRawBytes(data[32:48])
		dataMap["interface_uuid"] = strings.ToLower(g.ToFormatD())
		dataMap["interface_major"] = binary.LittleEndian.Uint16(data[48:50])
		dataMap["interface_minor"] = binary.LittleEndian.Uint16(data[50:52])
	}
	if ptype == 0 && len(data) >= 24 {
		dataMap["opnum"] = binary.LittleEndian.Uint16(data[22:24])
		dataMap["context_id"] = binary.LittleEndian.Uint16(data[20:22])
	}
	return parsedEvent{typ: typ, summary: fmt.Sprintf("DCE/RPC %s call=%d", typ, callID), data: dataMap}, true
}

func parseKerberos(data []byte) (parsedEvent, int, bool) {
	var asReq messages.ASReq
	if n, err := asReq.Unmarshal(data); err == nil {
		return parsedEvent{typ: "as_req", summary: "Kerberos AS-REQ", data: map[string]any{"realm": asReq.ReqBody.Realm, "client": principalString(asReq.ReqBody.CName), "service": principalString(asReq.ReqBody.SName), "etype": asReq.ReqBody.EType}}, n, true
	}
	var tgsReq messages.TGSReq
	if n, err := tgsReq.Unmarshal(data); err == nil {
		return parsedEvent{typ: "tgs_req", summary: "Kerberos TGS-REQ", data: map[string]any{"realm": tgsReq.ReqBody.Realm, "service": principalString(tgsReq.ReqBody.SName), "etype": tgsReq.ReqBody.EType}}, n, true
	}
	var apReq messages.APReq
	if n, err := apReq.Unmarshal(data); err == nil {
		return parsedEvent{typ: "ap_req", summary: "Kerberos AP-REQ", data: map[string]any{"service": principalString(apReq.Ticket.SName), "realm": apReq.Ticket.Realm}}, n, true
	}
	var krbErr messages.KRBError
	if n, err := krbErr.Unmarshal(data); err == nil {
		return parsedEvent{typ: "error", summary: fmt.Sprintf("Kerberos error %d: %s", krbErr.ErrorCode, krbErr.EText), data: map[string]any{"error_code": krbErr.ErrorCode, "realm": krbErr.Realm, "text": krbErr.EText}}, n, true
	}
	return parsedEvent{}, 0, false
}

func principalString(name messages.PrincipalName) string {
	return strings.Join(name.NameString, "/")
}

func sortEvents(events []Event) {
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
}
