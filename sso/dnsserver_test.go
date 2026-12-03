package sso

import (
	"context"
	"net"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// a one-record DNS server on loopback UDP
func startTXTServer(t *testing.T, name, value string) string {
	t.Helper()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}

			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
			b.EnableCompression()
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeTXT && q.Name.String() == name+"." {
				_ = b.TXTResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1},
					dnsmessage.TXTResource{TXT: []string{value}})
			}
			msg, err := b.Finish()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(msg, from)
		}
	}()

	return pc.LocalAddr().String()
}

func TestDNSServerEnv(t *testing.T) {
	addr := startTXTServer(t, "walk.example.org", "claviger-verification=abc")

	t.Run("unset: the system resolver", func(t *testing.T) {
		t.Setenv(DNSServerEnv, "")
		if resolver() != TXTResolver(net.DefaultResolver) {
			t.Fatal("expected the system resolver")
		}
	})

	t.Run("set: the named server answers", func(t *testing.T) {
		t.Setenv(DNSServerEnv, addr)
		values, err := resolver().LookupTXT(context.Background(), "walk.example.org")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(values, "claviger-verification=abc") || !DomainMatches(values, "abc") {
			t.Fatalf("got %v", values)
		}
	})

	t.Run("a stub wins over the setting", func(t *testing.T) {
		t.Setenv(DNSServerEnv, addr)
		stub := stubTXT{}
		restore := SetResolver(stub)
		defer restore()
		if _, ok := resolver().(stubTXT); !ok {
			t.Fatal("expected the stub")
		}
	})

	t.Run("a host without a port gets 53", func(t *testing.T) {
		t.Setenv(DNSServerEnv, "10.0.0.53")
		if got := dnsServer(); got != "10.0.0.53:53" {
			t.Fatalf("got %q", got)
		}
		t.Setenv(DNSServerEnv, "[::1]")
		if got := dnsServer(); got != "[::1]:53" {
			t.Fatalf("got %q", got)
		}
	})
}

type stubTXT struct{}

func (stubTXT) LookupTXT(context.Context, string) ([]string, error) { return nil, nil }
