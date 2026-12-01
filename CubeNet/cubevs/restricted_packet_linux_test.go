package cubevs

import (
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

func networkPort(p uint16) uint16 { return p<<8 | p>>8 }

func boundedBPFSpec(spec *ebpf.CollectionSpec) {
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
		if m.MaxEntries > 128 {
			m.MaxEntries = 128
		}
		if m.InnerMap != nil {
			m.InnerMap.Pinning = ebpf.PinNone
			if m.InnerMap.MaxEntries > 128 {
				m.InnerMap.MaxEntries = 128
			}
		}
	}
}
func restrictedPacket(proto uint8, port uint16, reply bool) []byte {
	size := 54
	if proto != 6 {
		size = 42
	}
	frame := make([]byte, size)
	copy(frame[:12], []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	ip[8] = 64
	ip[9] = proto
	binary.BigEndian.PutUint16(ip[2:4], uint16(size-14))
	src, dst := "169.254.68.6", "198.20.153.89"
	if reply {
		src, dst = "198.20.153.89", "1.1.1.1"
	}
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	l4 := frame[34:]
	sp, dp := uint16(12345), port
	if reply {
		sp, dp = port, 40000
	}
	binary.BigEndian.PutUint16(l4[0:2], sp)
	binary.BigEndian.PutUint16(l4[2:4], dp)
	if proto == 6 {
		l4[12] = 0x50
		l4[13] = 0x10
	} else if proto == 17 {
		binary.BigEndian.PutUint16(l4[4:6], 8)
	} else {
		l4[0] = 8
		if reply {
			l4[0] = 0
		}
		binary.BigEndian.PutUint16(l4[4:6], 12345)
	}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	sum = (sum & 0xffff) + (sum >> 16)
	sum = (sum & 0xffff) + (sum >> 16)
	binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
	return frame
}
func TestRestrictedActualBPFPortTTLRevocationAndNATReuse(t *testing.T) {
	if os.Getenv("RE8CH_REQUIRE_BPF_TEST") != "1" {
		t.Skip("requires isolated privileged Linux qualification worker")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := loadMvmtap()
	if err != nil {
		t.Fatal(err)
	}
	boundedBPFSpec(spec)
	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatalf("actual from_cube verifier: %+v", err)
	}
	defer collection.Close()
	index := uint32(0)
	ip := binary.LittleEndian.Uint32(net.ParseIP("198.20.153.89").To4())
	vmip := binary.LittleEndian.Uint32(net.ParseIP("172.16.0.2").To4())
	meta := mvmMetadata{Version: 1, IP: vmip}
	if err := collection.Maps["ifindex_to_mvmmeta"].Put(index, meta); err != nil {
		t.Fatal(err)
	}
	inner, err := ebpf.NewMap(spec.Maps["allow_out_v2"].InnerMap)
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	deny, err := ebpf.NewMap(spec.Maps["deny_out"].InnerMap)
	if err != nil {
		t.Fatal(err)
	}
	defer deny.Close()
	if err := collection.Maps["allow_out_v2"].Put(index, inner); err != nil {
		t.Fatal(err)
	}
	if err := collection.Maps["deny_out"].Put(index, deny); err != nil {
		t.Fatal(err)
	}
	if err := deny.Put(lpmKey{}, uint32(1)); err != nil {
		t.Fatal(err)
	}
	key := lpmKey{Prefixlen: 32, IP: ip}
	now, err := currentNS()
	if err != nil {
		t.Fatal(err)
	}
	active := netPolicyValueV2{Flags: netPolicyFlagL7Required, ExpiresAtNS: now + uint64(time.Minute)}
	if err := inner.Put(key, active); err != nil {
		t.Fatal(err)
	}
	// Seed ordinary NAT state and a source-port mapping that used to bypass policy.
	for _, proto := range []uint8{6, 17, 1} {
		for _, port := range []uint16{53, 443, 8443} {
			k := sessionKey{SourceIP: vmip, TargetIP: ip, SourcePort: networkPort(12345), TargetPort: port<<8 | port>>8, Version: 1, Protocol: proto}
			v := natSession{VMIfindex: index, VMIP: vmip, VMPort: k.SourcePort, NodeIP: binary.LittleEndian.Uint32(net.ParseIP("1.1.1.1").To4()), NodePort: 0x409c, State: 1}
			if err := collection.Maps["egress_sessions"].Put(k, v); err != nil {
				t.Fatal(err)
			}
		}
	}
	mapping := struct {
		Ifindex    uint32
		ListenPort uint16
		Reserved   uint16
	}{index, networkPort(49983), 0}
	if err := collection.Maps["local_port_mapping"].Put(mapping, uint16(0x501f)); err != nil {
		t.Fatal(err)
	}
	run := func(name string, proto uint8, port uint16, wantProxy bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			ret, out, err := collection.Programs["from_cube"].Test(restrictedPacket(proto, port, false))
			if err != nil {
				t.Fatal(err)
			}
			if wantProxy {
				if ret != 7 || len(out) < 48 || out[47]&4 != 0 {
					t.Fatalf("valid L7 path rejected: action=%d", ret)
				}
			} else if proto == 6 {
				if ret != 2 && (ret != 7 || len(out) < 48 || out[47]&4 == 0) {
					t.Fatalf("TCP escaped L7 boundary: action=%d", ret)
				}
			} else if ret != 2 {
				t.Fatalf("ordinary NAT reuse escaped: action=%d", ret)
			}
		})
	}
	// Native envd control replies remain available for files/process/cleanup.
	control := restrictedPacket(6, 40000, false)
	copy(control[30:34], net.ParseIP("10.1.1.1").To4())
	binary.BigEndian.PutUint16(control[34:36], 49983)
	action, _, err := collection.Programs["from_cube"].Test(control)
	if err != nil || action != 7 {
		t.Fatalf("native envd49983 reply locked out: action=%d err=%v", action, err)
	}
	// A fresh SYN from that mapped port remains rejected by the native branch.
	control[47] = 2
	action, _, err = collection.Programs["from_cube"].Test(control)
	if err != nil || action != 2 {
		t.Fatalf("mapped source port opened fresh egress: action=%d err=%v", action, err)
	}
	run("TCP443-proxy", 6, 443, true)
	run("TCP80-proxy", 6, 80, true)
	for _, port := range []uint16{22, 53, 8443} {
		run("TCP-other-port", 6, port, false)
	}
	run("UDP443-existingNAT", 17, 443, false)
	run("UDP53-existingNAT", 17, 53, false)
	run("ICMP-existingNAT", 1, 0, false)
	active.ExpiresAtNS = now - 1
	if err := inner.Put(key, active); err != nil {
		t.Fatal(err)
	}
	run("expired-TCP443-established", 6, 443, false)
	if err := inner.Delete(key); err != nil {
		t.Fatal(err)
	}
	run("revoked-TCP443-established", 6, 443, false)
	// Verify reverse-NAT cannot deliver an old direct session after L7 conversion.
	replySpec, err := loadNodenic()
	if err != nil {
		t.Fatal(err)
	}
	boundedBPFSpec(replySpec)
	replacements := map[string]*ebpf.Map{}
	for name, m := range collection.Maps {
		if name != ".rodata" && replySpec.Maps[name] != nil {
			replacements[name] = m
		}
	}
	replies, err := ebpf.NewCollectionWithOptions(replySpec, ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		t.Fatalf("actual from_world verifier: %+v", err)
	}
	defer replies.Close()
	active = netPolicyValueV2{Flags: netPolicyFlagL7Required, ExpiresAtNS: now + uint64(time.Minute)}
	if err := inner.Put(key, active); err != nil {
		t.Fatal(err)
	}
	// ingress_session resolves the same old egress key but policy must reject it.
	ingressValue := struct {
		Version  uint32
		VMIP     uint32
		VMPort   uint16
		Reserved [3]uint16
	}{1, vmip, networkPort(12345), [3]uint16{}}
	for _, proto := range []uint8{6, 17} {
		k := sessionKey{SourceIP: ip, TargetIP: binary.LittleEndian.Uint32(net.ParseIP("1.1.1.1").To4()), SourcePort: networkPort(8443), TargetPort: networkPort(40000), Protocol: proto}
		if err := collection.Maps["ingress_sessions"].Put(k, ingressValue); err != nil {
			t.Fatal(err)
		}
		ret, _, err := replies.Programs["from_world"].Test(restrictedPacket(proto, 8443, true))
		if err != nil {
			t.Fatal(err)
		}
		if ret != 2 {
			t.Fatalf("old reply NAT escaped current policy: proto=%d action=%d", proto, ret)
		}
		// The same tuple becomes unusable immediately on expiry/revocation.
		if err := inner.Put(key, netPolicyValueV2{ExpiresAtNS: now - 1}); err != nil {
			t.Fatal(err)
		}
		ret, _, err = replies.Programs["from_world"].Test(restrictedPacket(proto, 8443, true))
		if err != nil || ret != 2 {
			t.Fatal("expired reply NAT delivered", ret, err)
		}
		if err := inner.Delete(key); err != nil {
			t.Fatal(err)
		}
		ret, _, err = replies.Programs["from_world"].Test(restrictedPacket(proto, 8443, true))
		if err != nil || ret != 2 {
			t.Fatal("revoked reply NAT delivered", ret, err)
		}
		// An allowed direct destination still cannot inherit a previous VM lease.
		if err := inner.Put(key, netPolicyValueV2{}); err != nil {
			t.Fatal(err)
		}
		meta.Version = 2
		if err := collection.Maps["ifindex_to_mvmmeta"].Put(index, meta); err != nil {
			t.Fatal(err)
		}
		ret, _, err = replies.Programs["from_world"].Test(restrictedPacket(proto, 8443, true))
		if err != nil || ret != 2 {
			t.Fatal("old VM lease reply inherited", ret, err)
		}
		meta.Version = 1
		if err := collection.Maps["ifindex_to_mvmmeta"].Put(index, meta); err != nil {
			t.Fatal(err)
		}
		if err := inner.Put(key, active); err != nil {
			t.Fatal(err)
		}
	}
}
