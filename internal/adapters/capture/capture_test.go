package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	spnego "github.com/TheManticoreProject/Manticore/crypto/spnego"
	ntlmauth "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/authenticate"
	ntlmchallenge "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/challenge"
	ntlmneg "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/negotiate"
	ntlmflags "github.com/TheManticoreProject/Manticore/crypto/spnego/ntlm/message/negotiate/flags"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/syntax"
	"github.com/TheManticoreProject/Manticore/network/dcerpc/v5/pdu"
	"github.com/TheManticoreProject/Manticore/network/kerberos/v5/messages"
	"github.com/TheManticoreProject/Manticore/network/llmnr/class"
	"github.com/TheManticoreProject/Manticore/network/llmnr/llmnr_type"
	llmnrmessage "github.com/TheManticoreProject/Manticore/network/llmnr/message"
	llmnrheader "github.com/TheManticoreProject/Manticore/network/llmnr/message/header"
	smb2codes "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/message/commands/codes"
	smb2header "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/message/header"
	smb2flags "github.com/TheManticoreProject/Manticore/network/smb/smb_v20/message/header/flags"
	"github.com/TheManticoreProject/Manticore/windows/guid"
)

func TestPCAPClassicIngestAndEvents(t *testing.T) {
	smb := make([]byte, 64)
	copy(smb, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(smb[12:14], 9) // write
	ntlm := append([]byte("NTLMSSP\x00"), 3, 0, 0, 0)
	payload := append(smb, ntlm...)
	pkt := testEthernetTCP("10.0.0.5", "10.0.0.10", 49200, 445, 1000, payload)
	pcap := writeClassicPCAP([]Packet{{Timestamp: time.Unix(1700000000, 0).UTC(), LinkType: 1, Data: pkt}})
	packets, err := ParsePCAP(pcap)
	if err != nil || len(packets) != 1 {
		t.Fatalf("ParsePCAP packets=%d err=%v", len(packets), err)
	}
	streams, datagrams, err := Reassemble(packets)
	if err != nil || len(streams) != 1 || len(datagrams) != 0 {
		t.Fatalf("Reassemble streams=%d datagrams=%d err=%v", len(streams), len(datagrams), err)
	}
	events, err := Analyze(streams, datagrams)
	if err != nil {
		t.Fatal(err)
	}
	var smb2, ntlmAuth bool
	for _, e := range events {
		if e.Protocol == "smb2" && e.Type == "write" {
			smb2 = true
		}
		if e.Protocol == "ntlm" && e.Type == "authenticate" {
			ntlmAuth = true
		}
	}
	if !smb2 || !ntlmAuth {
		t.Fatalf("expected SMB2 write and NTLM authenticate, got %+v", events)
	}
}

func TestDCERPCBindAnnotatesRequest(t *testing.T) {
	guidObj, err := guid.FromFormatD("e3514235-4b06-11d1-ab04-00c04fc2dcd2")
	if err != nil {
		t.Fatal(err)
	}
	bind := &pdu.Bind{
		Header:       pdu.NewHeader(pdu.PacketTypeBind, pdu.PFCFirstFrag|pdu.PFCLastFrag, 1),
		MaxXmitFrag:  4280,
		MaxRecvFrag:  4280,
		AssocGroupID: 0,
		ContextList: []pdu.ContextElement{{
			ContextID:      0,
			AbstractSyntax: syntax.SyntaxID{UUID: *guidObj, MajorVersion: 5, MinorVersion: 0},
			TransferSyntaxes: []syntax.SyntaxID{
				syntax.NDRTransferSyntax(),
			},
		}},
	}
	bindBytes, err := bind.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	req := &pdu.Request{
		Header:    pdu.NewHeader(pdu.PacketTypeRequest, pdu.PFCFirstFrag|pdu.PFCLastFrag, 2),
		ContextID: 0,
		Opnum:     3,
	}
	reqBytes, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	streams := []Stream{{Key: "flow", Client: Endpoint{IP: "10.0.0.5", Port: 1}, Server: Endpoint{IP: "10.0.0.10", Port: 2}, ClientToServer: append(bindBytes, reqBytes...), FirstSeen: time.Unix(1, 0)}}
	events, err := Analyze(streams, nil)
	if err != nil {
		t.Fatal(err)
	}
	var request *Event
	for i := range events {
		if events[i].Protocol == "dcerpc" && events[i].Type == "request" {
			request = &events[i]
		}
	}
	if request == nil || request.Data["opnum"] != uint16(3) || request.Data["interface_uuid"] != "e3514235-4b06-11d1-ab04-00c04fc2dcd2" {
		t.Fatalf("unexpected DCE/RPC events: %+v", events)
	}
}

func TestDCERPCContextIDsAndPacketTypes(t *testing.T) {
	ifaceA, _ := guid.FromFormatD("e3514235-4b06-11d1-ab04-00c04fc2dcd2")
	ifaceB, _ := guid.FromFormatD("367abb81-9844-35f1-ad32-98f038001003")
	bind := &pdu.Bind{
		Header:      pdu.NewHeader(pdu.PacketTypeBind, pdu.PFCFirstFrag|pdu.PFCLastFrag, 1),
		MaxXmitFrag: 4280,
		MaxRecvFrag: 4280,
		ContextList: []pdu.ContextElement{
			{ContextID: 0, AbstractSyntax: syntax.SyntaxID{UUID: *ifaceA, MajorVersion: 5, MinorVersion: 0}, TransferSyntaxes: []syntax.SyntaxID{syntax.NDRTransferSyntax()}},
			{ContextID: 1, AbstractSyntax: syntax.SyntaxID{UUID: *ifaceB, MajorVersion: 3, MinorVersion: 0}, TransferSyntaxes: []syntax.SyntaxID{syntax.NDRTransferSyntax()}},
		},
	}
	bindBytes, err := bind.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	payload = append(payload, bindBytes...)
	for ctxID, opnum := range map[uint16]uint16{0: 3, 1: 12} {
		req := &pdu.Request{
			Header:    pdu.NewHeader(pdu.PacketTypeRequest, pdu.PFCFirstFrag|pdu.PFCLastFrag, uint32(opnum+10)),
			ContextID: ctxID,
			Opnum:     opnum,
		}
		b, err := req.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		payload = append(payload, b...)
	}
	stream := Stream{Key: "flow", Client: Endpoint{IP: "10.0.0.5", Port: 1}, Server: Endpoint{IP: "10.0.0.10", Port: 2}, ClientToServer: payload, FirstSeen: time.Unix(1, 0)}
	events, err := Analyze([]Stream{stream}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint16]string{}
	for _, e := range events {
		if e.Protocol == "dcerpc" && e.Type == "request" {
			cid, _ := e.Data["context_id"].(uint16)
			got[cid], _ = e.Data["interface_uuid"].(string)
		}
	}
	if got[0] != "e3514235-4b06-11d1-ab04-00c04fc2dcd2" || got[1] != "367abb81-9844-35f1-ad32-98f038001003" {
		t.Fatalf("multiplexed context annotations = %+v (events=%+v)", got, events)
	}
	// Verify all DCE/RPC v5 packet type labels, including 16..19 and 1..3.
	for pt, want := range map[pdu.PacketType]string{
		pdu.PacketTypePing: "ping", pdu.PacketTypeResponse: "response", pdu.PacketTypeFault: "fault",
		pdu.PacketTypeAuth3: "auth3", pdu.PacketTypeShutdown: "shutdown",
		pdu.PacketTypeCoCancel: "co_cancel", pdu.PacketTypeOrphaned: "orphaned",
	} {
		h := pdu.NewHeader(pt, pdu.PFCFirstFrag|pdu.PFCLastFrag, 9)
		h.FragLength = pdu.HeaderSize
		raw, err := h.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if event, _, ok := parseDCE(raw); !ok || event.typ != want {
			t.Fatalf("ptype %d: event=%+v ok=%v want=%q", pt, event, ok, want)
		}
	}
}

func TestSMB2HeaderDecoderSignedFlags(t *testing.T) {
	hdr := smb2header.NewHeader()
	hdr.Command = smb2codes.SMB2_WRITE
	hdr.Status = 0xC0000022
	hdr.Flags = smb2flags.SMB2_FLAGS_SIGNED | smb2flags.SMB2_FLAGS_SERVER_TO_REDIR
	hdr.MessageId = 42
	hdr.SessionId = 0x11223344
	hdr.TreeId = 7
	raw, err := hdr.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	stream := Stream{Key: "flow", Client: Endpoint{IP: "10.0.0.5", Port: 1}, Server: Endpoint{IP: "10.0.0.10", Port: 2}, ClientToServer: raw, FirstSeen: time.Unix(1, 0)}
	events, err := Analyze([]Stream{stream}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != "write" || events[0].Data["signed"] != true || events[0].Data["tree_id"] != uint32(7) {
		t.Fatalf("SMB2 decoded event = %+v", events)
	}
}

func TestNTLMIdentityAndSPNEGODecoding(t *testing.T) {
	neg, err := ntlmneg.CreateNegotiateMessage("", "", ntlmflags.NTLMSSP_NEGOTIATE_UNICODE|ntlmflags.NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY|ntlmflags.NTLMSSP_NEGOTIATE_KEY_EXCH, nil)
	if err != nil {
		t.Fatal(err)
	}
	chal, err := ntlmchallenge.CreateChallengeMessage(neg, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, "LAB", ntlmchallenge.TargetTypeDomain, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := ntlmauth.CreateAuthenticateMessage(chal, "alice", "Password123!", "LAB", "WS01")
	if err != nil {
		t.Fatal(err)
	}
	rawAuth, err := auth.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := spnego.CreateNegTokenInit(rawAuth)
	if err != nil {
		t.Fatal(err)
	}
	stream := Stream{Key: "flow", Client: Endpoint{IP: "10.0.0.5", Port: 1}, Server: Endpoint{IP: "10.0.0.10", Port: 2}, ClientToServer: wrapped, FirstSeen: time.Unix(1, 0)}
	events, err := Analyze([]Stream{stream}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Protocol != "ntlm" || events[0].Type != "authenticate" {
		t.Fatalf("NTLM events = %+v", events)
	}
	if events[0].Data["domain"] != "LAB" || events[0].Data["user"] != "alice" || events[0].Data["workstation"] != "WS01" {
		t.Fatalf("NTLM identity metadata = %+v", events[0].Data)
	}
}

func TestLinkTypeSLL2Preserved(t *testing.T) {
	pkt := testEthernetTCP("10.0.0.1", "10.0.0.2", 1234, 445, 1, []byte("x"))
	pcap := writeClassicPCAP([]Packet{{Timestamp: time.Unix(1, 0).UTC(), LinkType: 276, Data: pkt}})
	// Patch the classic header link type to SLL2 (276).
	binary.LittleEndian.PutUint32(pcap[20:24], 276)
	packets, err := ParsePCAP(pcap)
	if err != nil || len(packets) != 1 || packets[0].LinkType != 276 {
		t.Fatalf("SLL2 link type packets=%+v err=%v", packets, err)
	}
	pcapng := writePCAPNG(pkt)
	// IDB starts at SHB (28 bytes) + 8-byte block header; link type field at +8 of body.
	binary.LittleEndian.PutUint16(pcapng[28+8:28+10], 276)
	packets, err = ParsePCAP(pcapng)
	if err != nil || len(packets) != 1 || packets[0].LinkType != 276 {
		t.Fatalf("PCAPNG SLL2 link type packets=%+v err=%v", packets, err)
	}
}

func TestTCPSequenceWraparound(t *testing.T) {
	segs := []tcpSegment{
		{seq: 0xfffffffc, data: []byte("HELLO"), stamp: time.Unix(1, 0)},
		{seq: 0x00000001, data: []byte("WORLD"), stamp: time.Unix(2, 0)},
	}
	out, gaps, err := joinSegments(segs, DefaultLimits().MaxStreamBytes, DefaultLimits().MaxReassembledBytes, 0)
	if err != nil || gaps != 0 || string(out) != "HELLOWORLD" {
		t.Fatalf("wraparound reassembly = %q gaps=%d err=%v", out, gaps, err)
	}
}

func TestCaptureLimitsAndHostileGap(t *testing.T) {
	// A tiny segment pair with a huge sequence gap must fail fast without
	// allocating the 64 MiB gap buffer.
	segs := []tcpSegment{{seq: 1, data: []byte{1}}, {seq: 1 + 64*1024*1024, data: []byte{2}}}
	if _, _, err := joinSegments(segs, DefaultLimits().MaxStreamBytes, DefaultLimits().MaxReassembledBytes, 0); err == nil {
		t.Fatal("huge TCP stream gap must exceed MaxStreamBytes")
	} else if _, ok := err.(*LimitError); !ok {
		t.Fatalf("expected LimitError, got %T %v", err, err)
	}
	// Packet budget is enforced fail-closed.
	pcap := writeClassicPCAP([]Packet{{Timestamp: time.Unix(1, 0), LinkType: 1, Data: testEthernetTCP("10.0.0.1", "10.0.0.2", 1, 2, 1, []byte{1})}})
	if _, err := ParsePCAPReader(bytes.NewReader(pcap), Limits{MaxPackets: 0, MaxTotalBytes: 10}); err == nil {
		t.Fatal("total byte cap must reject oversized capture")
	}
}

func TestReassembleGlobalReassembledBudget(t *testing.T) {
	payload := make([]byte, 100)
	packets := []Packet{
		{Timestamp: time.Unix(1, 0), LinkType: 1, Data: testEthernetTCP("10.0.0.1", "10.0.0.2", 40001, 445, 1000, payload)},
		{Timestamp: time.Unix(1, 1), LinkType: 1, Data: testEthernetTCP("10.0.0.1", "10.0.0.2", 40001, 445, 1900, payload)},
		{Timestamp: time.Unix(1, 2), LinkType: 1, Data: testEthernetTCP("10.0.0.3", "10.0.0.4", 40002, 445, 1000, payload)},
		{Timestamp: time.Unix(1, 3), LinkType: 1, Data: testEthernetTCP("10.0.0.3", "10.0.0.4", 40002, 445, 1900, payload)},
	}
	// Each flow spans 1000 bytes (under MaxStreamBytes); together they exceed the
	// global reassembly budget and must fail closed before allocating flow two.
	_, _, err := ReassembleWithLimits(packets, Limits{MaxStreamBytes: 1024, MaxReassembledBytes: 1500})
	if err == nil {
		t.Fatal("combined flow allocations must exceed MaxReassembledBytes")
	}
	limitErr, ok := err.(*LimitError)
	if !ok || limitErr.Resource != "reassembled bytes" {
		t.Fatalf("expected reassembled-bytes LimitError, got %T %v", err, err)
	}
}

func TestPCAPNGIngest(t *testing.T) {
	pkt := testEthernetTCP("10.0.0.5", "10.0.0.10", 49200, 445, 1000, []byte{0xfe, 'S', 'M', 'B'})
	pcapng := writePCAPNG(pkt)
	packets, err := ParsePCAP(pcapng)
	if err != nil || len(packets) != 1 {
		t.Fatalf("ParsePCAPNG packets=%d err=%v hex=%x", len(packets), err, pcapng[:min(len(pcapng), 48)])
	}
	if !packets[0].Timestamp.Equal(time.Unix(1700000000, 0).UTC()) {
		t.Fatalf("timestamp=%v", packets[0].Timestamp)
	}
}

func TestTCPReassemblyOutOfOrderAndRetransmit(t *testing.T) {
	packets := []Packet{
		{Timestamp: time.Unix(1, 0), LinkType: 1, Data: testEthernetTCP("10.0.0.5", "10.0.0.10", 49200, 445, 106, []byte("world"))},
		{Timestamp: time.Unix(2, 0), LinkType: 1, Data: testEthernetTCP("10.0.0.5", "10.0.0.10", 49200, 445, 100, []byte("hello "))},
		{Timestamp: time.Unix(3, 0), LinkType: 1, Data: testEthernetTCP("10.0.0.5", "10.0.0.10", 49200, 445, 106, []byte("world"))},
	}
	streams, _, err := Reassemble(packets)
	if err != nil || len(streams) != 1 {
		t.Fatalf("streams=%d err=%v", len(streams), err)
	}
	if string(streams[0].ClientToServer) != "hello world" {
		t.Fatalf("reassembled=%q", streams[0].ClientToServer)
	}
}

func TestSMB2NegotiateEventTypeAndSegmentTimestamp(t *testing.T) {
	first := make([]byte, 64)
	copy(first, []byte{0xfe, 'S', 'M', 'B'})
	second := make([]byte, 64)
	copy(second, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(second[12:14], 9)
	t1 := time.Unix(10, 0).UTC()
	t2 := time.Unix(20, 0).UTC()
	stream := Stream{
		Key: "flow", Client: Endpoint{IP: "10.0.0.5", Port: 1}, Server: Endpoint{IP: "10.0.0.10", Port: 2},
		ClientToServer: append(first, second...), FirstSeen: t1,
		ClientToServerSegments: []StreamSegment{{Offset: 0, Length: 64, Timestamp: t1}, {Offset: 64, Length: 64, Timestamp: t2}},
	}
	events, err := Analyze([]Stream{stream}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Type != "negotiate" || events[1].Type != "write" {
		t.Fatalf("events=%+v", events)
	}
	if !events[0].Timestamp.Equal(t1) || !events[1].Timestamp.Equal(t2) {
		t.Fatalf("event timestamps=%v,%v want=%v,%v", events[0].Timestamp, events[1].Timestamp, t1, t2)
	}
}

func TestLLMNRResponseAnswerExtraction(t *testing.T) {
	msg := llmnrmessage.NewMessage()
	msg.Header.Identifier = 0x4242
	msg.Header.Flags = llmnrheader.FlagQR
	msg.AddAnswerClassINTypeA("fileserver", "10.0.0.66")
	data, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pkt := testEthernetUDP("10.0.0.66", "224.0.0.251", 5355, 5355, data)
	_, datagrams, err := Reassemble([]Packet{{Timestamp: time.Unix(1, 0), LinkType: 1, Data: pkt}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := Analyze(nil, datagrams)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if events[0].Data["response"] != true || events[0].Data["name"] != "fileserver" {
		t.Fatalf("LLMNR response metadata = %+v", events[0].Data)
	}
	ips, _ := events[0].Data["answer_ips"].([]string)
	if len(ips) != 1 || ips[0] != "10.0.0.66" {
		t.Fatalf("LLMNR answer_ips = %#v", events[0].Data["answer_ips"])
	}
}

func TestKerberosASRepTGSRepAndUDP(t *testing.T) {
	ticket := messages.Ticket{
		TktVno: 5,
		Realm:  "LAB.LOCAL",
		SName:  messages.PrincipalName{NameType: messages.NameTypeSRVInst, NameString: []string{"cifs", "host.lab.local"}},
		EncPart: messages.EncryptedData{
			EType:  23,
			Cipher: []byte{1, 2, 3, 4},
		},
	}
	client := messages.PrincipalName{NameType: messages.NameTypePrincipal, NameString: []string{"alice"}}
	asRep := messages.ASRep{
		CRealm: "LAB.LOCAL", CName: client, Ticket: ticket,
		EncPart: messages.EncryptedData{EType: 18, Cipher: []byte{5, 6, 7}},
	}
	asWire, err := asRep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tgsRep := messages.TGSRep{
		CRealm: "LAB.LOCAL", CName: client, Ticket: ticket,
		EncPart: messages.EncryptedData{EType: 18, Cipher: []byte{8, 9, 10}},
	}
	tgsWire, err := tgsRep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		wire []byte
		typ  string
	}{
		{"as_rep", asWire, "as_rep"},
		{"tgs_rep", tgsWire, "tgs_rep"},
	} {
		events, err := Analyze(nil, []Datagram{{
			Timestamp: time.Unix(1, 0), Source: Endpoint{IP: "10.0.0.10", Port: 88}, Dest: Endpoint{IP: "10.0.0.5", Port: 50000}, Data: tc.wire,
		}})
		if err != nil || len(events) != 1 {
			t.Fatalf("%s datagram events=%+v err=%v", tc.name, events, err)
		}
		if events[0].Protocol != "kerberos" || events[0].Type != tc.typ {
			t.Fatalf("%s event=%+v", tc.name, events[0])
		}
		if events[0].Data["ticket_etype"] != 23 {
			t.Fatalf("%s ticket_etype=%v want 23", tc.name, events[0].Data["ticket_etype"])
		}
	}
}

func TestLLMNREvent(t *testing.T) {
	msg := llmnrmessage.NewMessage()
	if err := msg.AddQuestion("printer.lab.local", llmnrmessageTypeA(), class.ClassIN); err != nil {
		t.Fatal(err)
	}
	data, err := msg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	pkt := testEthernetUDP("10.0.0.5", "224.0.0.251", 5355, 5355, data)
	_, datagrams, err := Reassemble([]Packet{{Timestamp: time.Unix(1, 0), LinkType: 1, Data: pkt}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := Analyze(nil, datagrams)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Protocol != "llmnr" || events[0].Data["name"] != "printer.lab.local" {
		t.Fatalf("events=%+v", events)
	}
}

func llmnrmessageTypeA() llmnr_type.Type { return llmnr_type.TypeA }

func testEthernetTCP(src, dst string, sport, dport uint16, seq uint32, payload []byte) []byte {
	return testEthernet(src, dst, 6, func(ipPayload []byte) []byte {
		tcp := make([]byte, 20+len(payload))
		binary.BigEndian.PutUint16(tcp[0:2], sport)
		binary.BigEndian.PutUint16(tcp[2:4], dport)
		binary.BigEndian.PutUint32(tcp[4:8], seq)
		tcp[12] = 5 << 4
		tcp[13] = 0x18
		binary.BigEndian.PutUint16(tcp[14:16], 65535)
		copy(tcp[20:], payload)
		return append(ipPayload, tcp...)
	})
}

func testEthernetUDP(src, dst string, sport, dport uint16, payload []byte) []byte {
	return testEthernet(src, dst, 17, func(ipPayload []byte) []byte {
		udp := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(udp[0:2], sport)
		binary.BigEndian.PutUint16(udp[2:4], dport)
		binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
		copy(udp[8:], payload)
		return append(ipPayload, udp...)
	})
}

func testEthernet(src, dst string, protocol byte, transport func([]byte) []byte) []byte {
	srcIP := net.ParseIP(src).To4()
	dstIP := net.ParseIP(dst).To4()
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(transport(nil))))
	copy(ip[12:16], srcIP)
	copy(ip[16:20], dstIP)
	ip[9] = protocol
	// The transport length is patched by the caller-specific closure below;
	// tests only need a parseable header, so use a generous total length.
	payload := transport(ip)
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(payload)))
	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0, 1, 2, 3, 4, 5})
	copy(eth[6:12], []byte{6, 7, 8, 9, 10, 11})
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	return append(eth, payload...)
}

func writeClassicPCAP(packets []Packet) []byte {
	var out bytes.Buffer
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 1)
	out.Write(header)
	for _, p := range packets {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[0:4], uint32(p.Timestamp.Unix()))
		binary.LittleEndian.PutUint32(rec[4:8], uint32(p.Timestamp.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(rec[8:12], uint32(len(p.Data)))
		binary.LittleEndian.PutUint32(rec[12:16], uint32(len(p.Data)))
		out.Write(rec)
		out.Write(p.Data)
	}
	return out.Bytes()
}

func writePCAPNG(packet []byte) []byte {
	var out bytes.Buffer
	block := func(kind uint32, body []byte) {
		b := make([]byte, 12+len(body))
		binary.LittleEndian.PutUint32(b[0:4], kind)
		binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)))
		copy(b[8:], body)
		binary.LittleEndian.PutUint32(b[len(b)-4:], uint32(len(b)))
		out.Write(b)
	}
	shb := make([]byte, 16)
	binary.LittleEndian.PutUint32(shb[0:4], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[4:6], 1)
	binary.LittleEndian.PutUint16(shb[6:8], 0)
	block(0x0a0d0d0a, shb)
	idb := make([]byte, 8)
	binary.LittleEndian.PutUint16(idb[0:2], 1)
	binary.LittleEndian.PutUint32(idb[4:8], 65535)
	block(1, idb)
	paddedLen := (len(packet) + 3) &^ 3
	epb := make([]byte, 20+paddedLen)
	micros := uint64(1700000000) * 1_000_000
	binary.LittleEndian.PutUint32(epb[4:8], uint32(micros>>32))
	binary.LittleEndian.PutUint32(epb[8:12], uint32(micros&0xffffffff))
	binary.LittleEndian.PutUint32(epb[12:16], uint32(len(packet)))
	binary.LittleEndian.PutUint32(epb[16:20], uint32(len(packet)))
	copy(epb[20:], packet)
	block(6, epb)
	return out.Bytes()
}
