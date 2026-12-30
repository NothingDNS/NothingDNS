package mdns

import (
	"net"
	"strings"
	"testing"

	"github.com/nothingdns/nothingdns/internal/protocol"
)

func TestInstanceLabelOnWire(t *testing.T) {
	svc := &Service{InstanceName: "my printer.2", ServiceType: "_ipp._tcp", Domain: "local.", HostName: "printer.local.", Port: 631}
	msg := protocol.NewMessage(protocol.Header{ANCount: 3})
	defer msg.Release()
	for _, build := range []func(*Service, uint32) (*protocol.ResourceRecord, error){servicePTRRecord, serviceSRVRecord, serviceTXTRecord} {
		rr, err := build(svc, 120)
		if err != nil {
			t.Fatal(err)
		}
		msg.Answers = append(msg.Answers, rr)
	}
	buf := make([]byte, msg.WireLength())
	n, err := msg.Pack(buf)
	if err != nil {
		t.Fatal(err)
	}
	got, err := protocol.UnpackMessage(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	defer got.Release()
	if len(got.Answers) != 3 {
		t.Fatal(len(got.Answers))
	}
	for _, rr := range got.Answers {
		owner := rr.Name
		if ptr, ok := rr.Data.(*protocol.RDataPTR); ok {
			owner = ptr.PtrDName
		}
		if owner.EscapedString() != `my printer\.2._ipp._tcp.local.` || owner.LabelsSlice()[0] != "my printer.2" {
			t.Errorf("instance labels %q", owner.LabelsSlice())
		}
	}
}

func TestRefuseUnpublishableServices(t *testing.T) {
	for _, v := range []struct {
		port int
		host string
		txt  map[string]string
	}{
		{-1, "host.local", nil}, {65536, "host.local", nil}, {80, "bad..local", nil},
		{80, "host.local", map[string]string{"a=b": "c"}},
		{80, "host.local", map[string]string{"k": "1", "K": "2"}},
		{80, "host.local", map[string]string{"a": strings.Repeat("x", 254)}},
	} {
		r := NewResponder(DefaultConfig(), nil)
		svc := &Service{InstanceName: "Box", ServiceType: "_http._tcp", Domain: "local", HostName: v.host, Port: v.port, TXT: v.txt}
		r.probedHostnames[svc.FullServiceName()] = true
		if r.RegisterService(svc) == nil || len(r.services) != 0 {
			t.Errorf("accepted %+v", v)
		}
	}
}

func TestDNSRegistrationIdentity(t *testing.T) {
	r := NewResponder(DefaultConfig(), nil)
	for _, host := range []string{"box.local", "BOX.LOCAL."} {
		r.probedHostnames[host] = true
		if err := r.RegisterHostname(host, net.IPv4(192, 0, 2, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.hostnames) != 1 {
		t.Errorf("duplicate hosts %v", r.hostnames)
	}
	if r.RegisterHostname("box.local", nil) == nil {
		t.Error("accepted nil IP")
	}
	for _, name := range []string{"K", "k", "K"} {
		svc := &Service{InstanceName: name, ServiceType: "_http._tcp", Domain: "local", HostName: "host.local.", Port: 80, TTL: 120}
		r.cache.Add(svc)
		r.probedHostnames[svc.FullServiceName()] = true
		if err := r.RegisterService(svc); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.services) != 2 || r.cache.Len() != 2 {
		t.Error("expected two distinct DNS names")
	}
	if svc := r.GetCachedService("K._HTTP._tcp.local"); svc == nil || svc.InstanceName != "k" {
		t.Errorf("lookup %v", svc)
	}
	r.UnregisterService("K._http._tcp.local")
	if len(r.services) != 1 {
		t.Error("unregister failed")
	}
}
