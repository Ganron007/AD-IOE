package capture

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	spnego "github.com/TheManticoreProject/Manticore/crypto/spnego"
	ntlmauth "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/authenticate"
	ntlmchallenge "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/challenge"
	ntlmheader "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/header"
	ntlmneg "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/negotiate"
	ntlmflags "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/negotiate/flags"
	ntlmtypes "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/types"
	"github.com/TheManticoreProject/Manticore/encoding/utf16"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/pdu"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/messages"
	llmnrmessage "github.com/TheManticoreProject/Manticore/network/llmnr/message"
	"github.com/TheManticoreProject/Manticore/network/netbios/nbns"
	smb2header "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/message/header"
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

type dceContextBinding struct {
	ContextID      uint16 `json:"context_id"`
	InterfaceUUID  string `json:"interface_uuid"`
	InterfaceMajor uint16 `json:"interface_major"`
	InterfaceMinor uint16 `json:"interface_minor"`
}

func contextIDFromData(v any) (uint16, bool) {
	switch id := v.(type) {
	case uint16:
		return id, true
	case uint32:
		return uint16(id), true
	case int:
		return uint16(id), true
	case float64:
		return uint16(id), true
	default:
		return 0, false
	}
}

func annotateDCEInterfaces(events []Event) {
	// Track presentation contexts per TCP stream: a single DCE/RPC association
	// can bind or alter-context several context IDs to different interfaces.
	byStream := map[string]map[uint16]string{}
	defaultUUID := map[string]string{}
	for i := range events {
		e := &events[i]
		if e.Protocol != "dcerpc" {
			continue
		}
		contexts := byStream[e.StreamKey]
		if contexts == nil {
			contexts = map[uint16]string{}
			byStream[e.StreamKey] = contexts
		}
		if bindings, ok := e.Data["contexts"].([]dceContextBinding); ok {
			for _, b := range bindings {
				if b.InterfaceUUID != "" {
					contexts[b.ContextID] = strings.ToLower(b.InterfaceUUID)
				}
			}
		}
		if uuid, _ := e.Data["interface_uuid"].(string); uuid != "" {
			uuid = strings.ToLower(uuid)
			if cid, ok := contextIDFromData(e.Data["context_id"]); ok {
				contexts[cid] = uuid
			} else {
				// Preserve the classic single-interface stream fallback when
				// the event has no explicit presentation-context binding.
				defaultUUID[e.StreamKey] = uuid
			}
			continue
		}
		if cid, ok := contextIDFromData(e.Data["context_id"]); ok {
			uuid := contexts[cid]
			if uuid == "" {
				uuid = defaultUUID[e.StreamKey]
			}
			if uuid != "" {
				if e.Data == nil {
					e.Data = map[string]any{}
				}
				e.Data["interface_uuid"] = uuid
			}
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
			if event, consumed, ok := parseDCE(payload[off:]); ok {
				add(off, "dcerpc", event.typ, event.summary, event.data)
				if consumed <= 0 {
					consumed = 16
				}
				off += consumed - 1
				continue
			}
		}
	}
	for off := 0; off < len(payload); off++ {
		// SPNEGO-wrapped NTLM tokens (SMB security blobs / DCE auth tokens).
		if payload[off] == 0x60 || payload[off] == 0xa1 {
			if consumed, token, ok := extractSPNEGOAt(payload[off:]); ok {
				if event, ok := parseNTLM(token); ok {
					add(off, "ntlm", event.typ, event.summary, event.data)
					off += consumed - 1
					continue
				}
			}
		}
		if off+12 <= len(payload) && string(payload[off:off+8]) == "NTLMSSP\x00" {
			if event, ok := parseNTLM(payload[off:]); ok {
				add(off, "ntlm", event.typ, event.summary, event.data)
				off += 11
				continue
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

// extractSPNEGOAt parses one ASN.1 SPNEGO token starting at data[0] and returns
// its encoded length and the contained bare NTLM message.
func extractSPNEGOAt(data []byte) (int, []byte, bool) {
	if len(data) < 4 || (data[0] != 0x60 && data[0] != 0xa1) {
		return 0, nil, false
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(data, &raw)
	if err != nil {
		return 0, nil, false
	}
	consumed := len(data) - len(rest)
	if consumed <= 0 || consumed > len(data) {
		return 0, nil, false
	}
	token, err := spnego.ExtractNTLMToken(data[:consumed])
	if err != nil || len(token) == 0 {
		return 0, nil, false
	}
	return consumed, token, true
}

func analyzeDatagram(d Datagram) []Event {
	if d.Source.Port == 5355 || d.Dest.Port == 5355 {
		var msg llmnrmessage.Message
		if _, err := msg.Unmarshal(d.Data); err == nil {
			data := map[string]any{
				"transaction_id": msg.Header.Identifier,
				"questions":      len(msg.Questions),
				"answers":        len(msg.Answers),
				"response":       msg.Header.Flags.IsResponse(),
				"conflict":       msg.Header.Flags.IsConflict(),
			}
			name := ""
			if len(msg.Questions) > 0 {
				name = string(msg.Questions[0].Name)
			} else if len(msg.Answers) > 0 {
				name = string(msg.Answers[0].Name)
			}
			if name != "" {
				data["name"] = name
			}
			var ips []string
			for i := range msg.Answers {
				if ip, err := msg.Answers[i].AsA(); err == nil {
					ips = append(ips, ip.String())
				} else if ip, err := msg.Answers[i].AsAAAA(); err == nil {
					ips = append(ips, ip.String())
				}
			}
			if len(ips) > 0 {
				data["answer_ips"] = ips
			}
			summary := "LLMNR response"
			if msg.Header.Flags.IsQuery() {
				summary = "LLMNR query for " + name
			} else if name != "" {
				summary = "LLMNR response for " + name
			}
			return []Event{{Timestamp: d.Timestamp, Protocol: "llmnr", Type: "message", Source: d.Source.String(), Dest: d.Dest.String(), Summary: summary, Data: data}}
		}
	}
	if d.Source.Port == 137 || d.Dest.Port == 137 {
		var packet nbns.NBNSPacket
		if _, err := packet.Unmarshal(d.Data); err == nil {
			data := map[string]any{
				"transaction_id": packet.Header.TransactionID,
				"flags":          packet.Header.Flags,
				"questions":      packet.Header.Questions,
				"answers":        packet.Header.Answers,
				"response":       packet.Header.Flags&nbns.FlagResponse != 0,
			}
			name := ""
			if len(packet.Questions) > 0 && packet.Questions[0].Name != nil {
				name = packet.Questions[0].Name.Name
			} else if len(packet.Answers) > 0 && packet.Answers[0].Name != nil {
				name = packet.Answers[0].Name.Name
			}
			if name != "" {
				data["name"] = name
			}
			var ips []string
			for _, rr := range packet.Answers {
				if rr.Type != 0x0020 { // NB resource record
					continue
				}
				for off := 0; off+6 <= len(rr.RData); off += 6 {
					if ip, err := nbns.ParseIPFromRData(rr.RData[off : off+6]); err == nil {
						ips = append(ips, ip.String())
					}
				}
			}
			if len(ips) > 0 {
				data["answer_ips"] = ips
			}
			summary := "NBNS message"
			if len(packet.Questions) > 0 {
				summary = "NBNS query for " + name
			} else if packet.Header.Flags&nbns.FlagResponse != 0 && name != "" {
				summary = "NBNS response for " + name
			}
			return []Event{{Timestamp: d.Timestamp, Protocol: "nbns", Type: "message", Source: d.Source.String(), Dest: d.Dest.String(), Summary: summary, Data: data}}
		}
	}
	if d.Source.Port == 88 || d.Dest.Port == 88 || d.Source.Port == 464 || d.Dest.Port == 464 {
		var out []Event
		for off := 0; off < len(d.Data); {
			switch d.Data[off] {
			case 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x74, 0x75, 0x7e:
				if event, consumed, ok := parseKerberos(d.Data[off:]); ok {
					out = append(out, Event{Timestamp: d.Timestamp, Protocol: "kerberos", Type: event.typ, Source: d.Source.String(), Dest: d.Dest.String(), Summary: event.summary, Data: event.data})
					if consumed <= 0 {
						consumed = 1
					}
					off += consumed
					continue
				}
			}
			off++
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

type parsedEvent struct {
	typ, summary string
	data         map[string]any
}

func parseSMB2(data []byte) (parsedEvent, bool) {
	var hdr smb2header.Header
	if _, err := hdr.Unmarshal(data); err != nil {
		return parsedEvent{}, false
	}
	command := uint16(hdr.Command)
	typ := strings.ToLower(hdr.Command.String())
	if strings.HasPrefix(typ, "commandcode(") {
		typ = fmt.Sprintf("command_%d", command)
	}
	dataMap := map[string]any{
		"command":    command,
		"status":     uint32(hdr.Status),
		"message_id": uint64(hdr.MessageId),
		"session_id": uint64(hdr.SessionId),
		"tree_id":    uint32(hdr.TreeId),
		"flags":      uint32(hdr.Flags),
		"signed":     hdr.Flags.IsSigned(),
	}
	if hdr.Flags.IsAsync() {
		dataMap["async_id"] = uint64(hdr.AsyncId)
	}
	return parsedEvent{
		typ:     typ,
		summary: fmt.Sprintf("SMB2 %s status=0x%08x", typ, uint32(hdr.Status)),
		data:    dataMap,
	}, true
}

func pduTypeLabel(pt pdu.PacketType) string {
	label := pt.String()
	if label == "unknown" {
		return fmt.Sprintf("ptype_%d", uint8(pt))
	}
	return label
}

func dceContextBindings(contexts []pdu.ContextElement) []dceContextBinding {
	out := make([]dceContextBinding, 0, len(contexts))
	for _, ctx := range contexts {
		out = append(out, dceContextBinding{
			ContextID:      ctx.ContextID,
			InterfaceUUID:  strings.ToLower(ctx.AbstractSyntax.UUID.ToFormatD()),
			InterfaceMajor: ctx.AbstractSyntax.MajorVersion,
			InterfaceMinor: ctx.AbstractSyntax.MinorVersion,
		})
	}
	return out
}

func parseDCE(data []byte) (parsedEvent, int, bool) {
	if len(data) < pdu.HeaderSize {
		return parsedEvent{}, 0, false
	}
	var hdr pdu.Header
	if _, err := hdr.Unmarshal(data); err != nil {
		return parsedEvent{}, 0, false
	}
	if hdr.RPCVersion != 5 {
		return parsedEvent{}, 0, false
	}
	fragLen := int(hdr.FragLength)
	if fragLen < pdu.HeaderSize || fragLen > len(data) {
		return parsedEvent{}, 0, false
	}
	typ := pduTypeLabel(hdr.PacketType)
	dataMap := map[string]any{
		"ptype":           uint8(hdr.PacketType),
		"call_id":         hdr.CallID,
		"fragment_length": fragLen,
	}
	recordContexts := func(bindings []dceContextBinding) {
		if len(bindings) == 0 {
			return
		}
		dataMap["contexts"] = bindings
		dataMap["interface_uuid"] = bindings[0].InterfaceUUID
		dataMap["interface_major"] = bindings[0].InterfaceMajor
		dataMap["interface_minor"] = bindings[0].InterfaceMinor
	}
	switch hdr.PacketType {
	case pdu.PacketTypeRequest:
		var req pdu.Request
		if _, err := req.Unmarshal(data[:fragLen]); err == nil {
			dataMap["opnum"] = req.Opnum
			dataMap["context_id"] = req.ContextID
		}
	case pdu.PacketTypeResponse:
		var resp pdu.Response
		if _, err := resp.Unmarshal(data[:fragLen]); err == nil {
			dataMap["context_id"] = resp.ContextID
		}
	case pdu.PacketTypeFault:
		var fault pdu.Fault
		if _, err := fault.Unmarshal(data[:fragLen]); err == nil {
			dataMap["context_id"] = fault.ContextID
			dataMap["status"] = fault.Status
		}
	case pdu.PacketTypeBind:
		var bind pdu.Bind
		if _, err := bind.Unmarshal(data[:fragLen]); err == nil {
			recordContexts(dceContextBindings(bind.ContextList))
		}
	case pdu.PacketTypeAlterContext:
		// Manticore's pdu package has no dedicated alter_context decoder; its
		// body layout matches Bind, so decode a type-adjusted copy with
		// pdu.Bind.Unmarshal to preserve the context list.
		copyData := append([]byte(nil), data[:fragLen]...)
		copyData[2] = byte(pdu.PacketTypeBind)
		var bind pdu.Bind
		if _, err := bind.Unmarshal(copyData); err == nil {
			recordContexts(dceContextBindings(bind.ContextList))
		}
	case pdu.PacketTypeBindAck:
		var ack pdu.BindAck
		if _, err := ack.Unmarshal(data[:fragLen]); err == nil {
			dataMap["accepted"] = ack.Accepted()
			dataMap["results"] = len(ack.Results)
		}
	case pdu.PacketTypeBindNak:
		var nak pdu.BindNak
		if _, err := nak.Unmarshal(data[:fragLen]); err == nil {
			dataMap["reject_reason"] = nak.RejectReason
		}
	case pdu.PacketTypeAuth3:
		var auth pdu.Auth3
		if _, err := auth.Unmarshal(data[:fragLen]); err == nil {
			dataMap["auth_length"] = len(auth.AuthValue)
		}
	}
	return parsedEvent{
		typ:     typ,
		summary: fmt.Sprintf("DCE/RPC %s call=%d", typ, hdr.CallID),
		data:    dataMap,
	}, fragLen, true
}

func decodeNTLMString(raw []byte, flags ntlmflags.NegotiateFlags) string {
	if len(raw) == 0 {
		return ""
	}
	if flags.HasFlag(ntlmflags.NTLMSSP_NEGOTIATE_UNICODE) {
		return utf16.DecodeUTF16LE(raw)
	}
	return string(raw)
}

func parseNTLM(data []byte) (parsedEvent, bool) {
	var hdr ntlmheader.Header
	if _, err := hdr.Unmarshal(data); err != nil {
		return parsedEvent{}, false
	}
	msgType := uint32(hdr.MessageType)
	typ := map[ntlmtypes.MessageType]string{
		ntlmtypes.MESSAGE_TYPE_NEGOTIATE:    "negotiate",
		ntlmtypes.MESSAGE_TYPE_CHALLENGE:    "challenge",
		ntlmtypes.MESSAGE_TYPE_AUTHENTICATE: "authenticate",
	}[hdr.MessageType]
	if typ == "" {
		return parsedEvent{}, false
	}
	dataMap := map[string]any{"message_type": msgType}
	switch hdr.MessageType {
	case ntlmtypes.MESSAGE_TYPE_NEGOTIATE:
		var msg ntlmneg.NegotiateMessage
		if _, err := msg.Unmarshal(data); err == nil {
			dataMap["negotiate_flags"] = uint32(msg.NegotiateFlags)
			if domain := decodeNTLMString(msg.DomainName, msg.NegotiateFlags); domain != "" {
				dataMap["domain"] = domain
			}
			if workstation := decodeNTLMString(msg.Workstation, msg.NegotiateFlags); workstation != "" {
				dataMap["workstation"] = workstation
			}
		}
	case ntlmtypes.MESSAGE_TYPE_CHALLENGE:
		var msg ntlmchallenge.ChallengeMessage
		if _, err := msg.Unmarshal(data); err == nil {
			dataMap["negotiate_flags"] = uint32(msg.NegotiateFlags)
			if target := decodeNTLMString(msg.TargetName, msg.NegotiateFlags); target != "" {
				dataMap["target_name"] = target
			}
		}
	case ntlmtypes.MESSAGE_TYPE_AUTHENTICATE:
		var msg ntlmauth.AuthenticateMessage
		if _, err := msg.Unmarshal(data); err == nil {
			dataMap["negotiate_flags"] = uint32(msg.NegotiateFlags)
			if domain := decodeNTLMString(msg.DomainName, msg.NegotiateFlags); domain != "" {
				dataMap["domain"] = domain
			}
			if user := decodeNTLMString(msg.UserName, msg.NegotiateFlags); user != "" {
				dataMap["user"] = user
			}
			if workstation := decodeNTLMString(msg.Workstation, msg.NegotiateFlags); workstation != "" {
				dataMap["workstation"] = workstation
			}
		}
	}
	return parsedEvent{typ: typ, summary: "NTLM " + typ, data: dataMap}, true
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
	var asRep messages.ASRep
	if n, err := asRep.Unmarshal(data); err == nil {
		return parsedEvent{typ: "as_rep", summary: "Kerberos AS-REP", data: map[string]any{
			"realm":          asRep.CRealm,
			"client":         principalString(asRep.CName),
			"service":        principalString(asRep.Ticket.SName),
			"ticket_etype":   asRep.Ticket.EncPart.EType,
			"selected_etype": asRep.Ticket.EncPart.EType,
			"etype":          asRep.Ticket.EncPart.EType,
			"enc_part_etype": asRep.EncPart.EType,
			"ticket_realm":   asRep.Ticket.Realm,
		}}, n, true
	}
	var tgsRep messages.TGSRep
	if n, err := tgsRep.Unmarshal(data); err == nil {
		return parsedEvent{typ: "tgs_rep", summary: "Kerberos TGS-REP", data: map[string]any{
			"realm":          tgsRep.CRealm,
			"client":         principalString(tgsRep.CName),
			"service":        principalString(tgsRep.Ticket.SName),
			"ticket_etype":   tgsRep.Ticket.EncPart.EType,
			"selected_etype": tgsRep.Ticket.EncPart.EType,
			"etype":          tgsRep.Ticket.EncPart.EType,
			"enc_part_etype": tgsRep.EncPart.EType,
			"ticket_realm":   tgsRep.Ticket.Realm,
		}}, n, true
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
