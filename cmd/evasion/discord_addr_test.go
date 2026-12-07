package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
)

type addrFixture struct {
	mu     sync.Mutex
	dialed []string
	p      *discordAddrPicker
}

func newAddrFixture(records map[string][]string, working map[string]bool, serving map[string]bool) *addrFixture {
	f := &addrFixture{}
	base := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		f.mu.Lock()
		f.dialed = append(f.dialed, addr)
		f.mu.Unlock()
		return nil, errors.New("no network in test")
	}
	f.p = newDiscordAddrPicker(base, nil)
	f.p.lookup = func(_ context.Context, host string) ([]string, error) { return records[host], nil }
	f.p.probe = func(_ context.Context, ip string) (string, bool) { return "", working[ip] }
	f.p.serves = func(_ context.Context, ip, host string) bool { return serving[ip+"|"+host] }
	return f
}

func (f *addrFixture) dial(addr string) string {
	f.mu.Lock()
	f.dialed = nil
	f.mu.Unlock()
	_, _ = f.p.dial(context.Background(), "tcp", addr)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dialed[0]
}

func TestDiscordAddrPrefersWorkingOwnAddress(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.137.232", "162.159.128.233"}, "www.cloudflare.com": {"104.16.1.1"}},
		map[string]bool{"162.159.128.233": true, "104.16.1.1": true},
		map[string]bool{"162.159.128.233|discord.com": true, "162.159.128.233|gateway.discord.gg": true},
	)
	if !f.p.scan(context.Background()) {
		t.Fatal("working address not found")
	}
	if got := f.dial("discord.com:443"); got != "162.159.128.233:443" {
		t.Fatalf("discord.com dialed %s", got)
	}
	if got := f.dial("gateway.discord.gg:443"); got != "162.159.128.233:443" {
		t.Fatalf("gateway dialed %s", got)
	}
	// Адрес не отдаёт сертификат узла — узел идёт обычным путём.
	if got := f.dial("cdn.discordapp.com:443"); got != "cdn.discordapp.com:443" {
		t.Fatalf("unverified host dialed %s", got)
	}
	// Голос, пакеты обновления и посторонние порты не трогаются.
	for _, addr := range []string{"c-arn07.discord.media:443", "stable.dl2.discordapp.net:443", "discord.com:2053", "example.com:443"} {
		if got := f.dial(addr); got != addr {
			t.Fatalf("%s dialed %s", addr, got)
		}
	}
}

func TestDiscordAddrFallsBackToPoolAndToDirect(t *testing.T) {
	f := newAddrFixture(
		map[string][]string{"discord.com": {"162.159.137.232"}, "www.cloudflare.com": {"104.16.1.1"}},
		map[string]bool{"104.16.1.1": true},
		map[string]bool{"104.16.1.1|discord.com": true},
	)
	if !f.p.scan(context.Background()) {
		t.Fatal("pool address not used")
	}
	if got := f.dial("discord.com:443"); got != "104.16.1.1:443" {
		t.Fatalf("dialed %s", got)
	}
	none := newAddrFixture(map[string][]string{"discord.com": {"162.159.137.232"}}, nil, nil)
	if none.p.scan(context.Background()) {
		t.Fatal("frozen address accepted")
	}
	if got := none.dial("discord.com:443"); got != "discord.com:443" {
		t.Fatalf("dialed %s", got)
	}
}
