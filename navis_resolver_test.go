package zannotate

import (
	"net"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/zmap/dns"
	"github.com/zmap/zdns/v2/src/zdns"
)

func TestExplicitResolverFamilies(t *testing.T) {
	for _, test := range []struct {
		name string
		mode zdns.IPVersionMode
		v4   int
		v6   int
	}{
		{"192.0.2.53", zdns.IPv4Only, 1, 0},
		{"2001:db8::53", zdns.IPv6Only, 0, 1},
		{"192.0.2.53, 2001:db8::53", zdns.IPv4OrIPv6, 1, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := zdns.NewResolverConfig()
			if err := configureExternalResolvers(cfg, test.name); err != nil {
				t.Fatal(err)
			}
			if cfg.IPVersionMode != test.mode || len(cfg.ExternalNameServersV4) != test.v4 || len(cfg.ExternalNameServersV6) != test.v6 {
				t.Fatalf("unexpected resolver config: %v %v", cfg.ExternalNameServersV4, cfg.ExternalNameServersV6)
			}
		})
	}
	cfg := zdns.NewResolverConfig()
	if err := configureExternalResolvers(cfg, "192.0.2.53, invalid"); err == nil {
		t.Fatal("accepted invalid resolver list")
	}
}

func TestExplicitResolversOnLoopback(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			requests.Add(1)
			reply := new(dns.Msg)
			reply.SetReply(req)
			if len(req.Question) == 1 {
				q := req.Question[0]
				header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
				switch q.Qtype {
				case dns.TypePTR:
					reply.Answer = []dns.RR{&dns.PTR{Hdr: header, Ptr: "fixture.example."}}
				case dns.TypeTXT:
					reply.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: []string{"64512 | 192.0.2.0/24 | ZZ | example | 2025-01-01"}}}
				}
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	<-started
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	ip := net.ParseIP("192.0.2.10")

	rdns := RDNSAnnotatorFactory{RawResolvers: "127.0.0.1", timeoutSecs: 1}
	if err := rdns.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	rdns.zdnsConfig.ExternalNameServersV4[0].Port = port
	rdns.zdnsConfig.LocalAddrsV4 = []net.IP{net.IPv4(127, 0, 0, 1)}
	r := rdns.MakeAnnotator(0)
	if err := r.Initialize(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	result := r.Annotate(ip).(*RDNSOutput)
	if result.Status != "" || !reflect.DeepEqual(result.DomainNames, []string{"fixture.example"}) {
		t.Fatalf("unexpected PTR reply: %+v", result)
	}

	cymru := CymruAnnotatorFactory{RawResolvers: "127.0.0.1", timeoutSecs: 1, queryOriginASN: true}
	if err := cymru.Initialize(nil); err != nil {
		t.Fatal(err)
	}
	cymru.zdnsConfig.ExternalNameServersV4[0].Port = port
	cymru.zdnsConfig.LocalAddrsV4 = []net.IP{net.IPv4(127, 0, 0, 1)}
	c := cymru.MakeAnnotator(0)
	if err := c.Initialize(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	origin := c.Annotate(ip).(*CymruResult)
	if !reflect.DeepEqual(origin.OriginASNs, []uint32{64512}) {
		t.Fatalf("unexpected TXT reply: %+v", origin)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("configured resolver received %d queries, want 2", got)
	}
	if err := server.Shutdown(); err != nil {
		t.Fatal(err)
	}
	unavailableIP := net.ParseIP("192.0.2.11")
	failedPTR := r.Annotate(unavailableIP).(*RDNSOutput)
	if failedPTR.Status != "lookup_error" || len(failedPTR.DomainNames) != 0 {
		t.Fatalf("configured resolver failure was lost: %+v", failedPTR)
	}
	failedTXT := c.Annotate(unavailableIP).(CymruResult)
	if failedTXT.Status != "lookup_error" || len(failedTXT.OriginASNs) != 0 {
		t.Fatalf("configured resolver failure was lost: %+v", failedTXT)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expected no successful requests after resolver shutdown, got %d", got)
	}
}
