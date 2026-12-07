package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fitting-1c/evasion/internal/netbind"
)

// Подбор адреса Discord.
//
// Провайдер замораживает часть адресов Cloudflare после нескольких килобайт
// ответа независимо от имени узла: рукопожатие проходит, страница не доходит.
// Приёмы над ClientHello на это не влияют, зато один и тот же узел Discord
// обслуживают много адресов. Подбор скачивает страницу discord.com с каждого
// адреса-кандидата и ведёт клиента Discord (он идёт через локальный прокси)
// на адрес, с которого загрузка дошла целиком. Всё происходит на этом
// компьютере: внешний сервер не нужен.
const (
	discordAddrStartDelay = 4 * time.Second
	discordAddrRescan     = 10 * time.Minute
	discordAddrRetry      = 90 * time.Second
	discordAddrMinGap     = 30 * time.Second
	discordAddrParallel   = 4
	discordAddrVerify     = 4 * time.Second
)

// discordAddrOwnHosts — узлы Discord за Cloudflare: их адреса проверяются
// первыми и только их соединения переводятся на подобранный адрес.
var discordAddrOwnHosts = []string{"discord.com", "gateway.discord.gg", "cdn.discordapp.com", "updates.discord.com"}

// discordAddrPoolHosts — посторонние узлы той же сети: их адреса пробуются,
// когда все собственные адреса Discord заморожены.
var discordAddrPoolHosts = []string{"www.cloudflare.com", "cdnjs.cloudflare.com", "speed.cloudflare.com", "one.one.one.one"}

type discordAddrPicker struct {
	base   netbind.DialContextFunc
	log    *slog.Logger
	lookup func(ctx context.Context, host string) ([]string, error)
	// probe скачивает страницу Discord через данный адрес.
	probe func(ctx context.Context, ip string) (string, bool)
	// serves проверяет, что адрес отдаёт верный сертификат узла.
	serves func(ctx context.Context, ip, host string) bool

	mu     sync.Mutex
	good   []string
	served map[string]bool
	wake   chan struct{}
}

func newDiscordAddrPicker(base netbind.DialContextFunc, logger *slog.Logger) *discordAddrPicker {
	p := &discordAddrPicker{base: base, log: logger, served: make(map[string]bool), wake: make(chan struct{}, 1)}
	p.lookup = func(ctx context.Context, host string) ([]string, error) {
		addrs, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
		out := make([]string, 0, len(addrs))
		for _, addr := range addrs {
			out = append(out, addr.String())
		}
		return out, err
	}
	p.probe = func(ctx context.Context, ip string) (string, bool) {
		return discordDownloadCheck(ctx, pinnedDial(base, ip))
	}
	p.serves = func(ctx context.Context, ip, host string) bool {
		ctx, cancel := context.WithTimeout(ctx, discordAddrVerify)
		defer cancel()
		raw, err := base(ctx, "tcp4", net.JoinHostPort(ip, "443"))
		if err != nil {
			return false
		}
		defer raw.Close()
		return tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).HandshakeContext(ctx) == nil
	}
	return p
}

func pinnedDial(base netbind.DialContextFunc, ip string) netbind.DialContextFunc {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return base(ctx, "tcp4", net.JoinHostPort(ip, port))
	}
}

// discordAddrHost сообщает, что узел Discord стоит за Cloudflare и его можно
// вести через подобранный адрес. Голосовые узлы и узел пакетов обновления
// живут на других адресах и сюда не входят.
func discordAddrHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, zone := range []string{"discord.com", "discord.gg"} {
		if host == zone || strings.HasSuffix(host, "."+zone) {
			return true
		}
	}
	return host == "cdn.discordapp.com"
}

func (p *discordAddrPicker) candidates(ctx context.Context) (own, pool []string) {
	seen := map[string]bool{}
	collect := func(hosts []string) []string {
		var out []string
		for _, host := range hosts {
			ips, _ := p.lookup(ctx, host)
			sort.Strings(ips)
			for _, ip := range ips {
				if !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
		}
		return out
	}
	return collect(discordAddrOwnHosts), collect(discordAddrPoolHosts)
}

// test проверяет адреса параллельно и возвращает прошедшие в исходном порядке.
func (p *discordAddrPicker) test(ctx context.Context, ips []string) (good []string, report []string) {
	results := make([]bool, len(ips))
	notes := make([]string, len(ips))
	slots := make(chan struct{}, discordAddrParallel)
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			notes[i], results[i] = p.probe(ctx, ip)
		}()
	}
	wg.Wait()
	for i, ip := range ips {
		verdict := "заморожен"
		if results[i] {
			verdict = "ok"
			good = append(good, ip)
		}
		report = append(report, ip+" "+verdict)
	}
	return good, report
}

func (p *discordAddrPicker) scan(ctx context.Context) bool {
	own, pool := p.candidates(ctx)
	good, report := p.test(ctx, own)
	source := "собственные адреса Discord"
	if len(good) == 0 && ctx.Err() == nil {
		var poolReport []string
		good, poolReport = p.test(ctx, pool)
		report = append(report, poolReport...)
		source = "другие адреса той же сети"
	}
	if ctx.Err() != nil {
		return false
	}
	p.mu.Lock()
	changed := strings.Join(p.good, ",") != strings.Join(good, ",")
	p.good = good
	if changed {
		p.served = make(map[string]bool)
	}
	p.mu.Unlock()
	if p.log == nil {
		return len(good) > 0
	}
	switch {
	case len(good) == 0:
		p.log.Warn("подбор адреса Discord: загрузка не дошла ни с одного адреса", "адреса", strings.Join(report, ", "))
	case len(good) == len(own) && source == "собственные адреса Discord":
		p.log.Info("подбор адреса Discord: все адреса отдают загрузку, замена не нужна", "адреса", strings.Join(report, ", "))
	default:
		p.log.Info("подбор адреса Discord: клиент переведён на адреса, с которых загрузка доходит",
			"источник", source, "выбраны", strings.Join(good, ", "), "адреса", strings.Join(report, ", "))
	}
	return len(good) > 0
}

func (p *discordAddrPicker) run(ctx context.Context) {
	if !sleepContext(ctx, discordAddrStartDelay) {
		return
	}
	for {
		started := time.Now()
		pause := discordAddrRetry
		if p.scan(ctx) {
			pause = discordAddrRescan
		}
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-p.wake:
			timer.Stop()
			if gap := discordAddrMinGap - time.Since(started); gap > 0 && !sleepContext(ctx, gap) {
				return
			}
		}
	}
}

// recheck просит перепроверить адреса: соединение клиента зависло.
func (p *discordAddrPicker) recheck() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// dial ведёт узлы Discord за Cloudflare на подобранный адрес, если тот отдаёт
// сертификат этого узла; всё остальное и любой отказ идут обычным путём.
func (p *discordAddrPicker) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" || !discordAddrHost(host) || net.ParseIP(host) != nil {
		return p.base(ctx, network, addr)
	}
	p.mu.Lock()
	good := append([]string(nil), p.good...)
	p.mu.Unlock()
	for _, ip := range good {
		key := ip + "|" + strings.ToLower(host)
		p.mu.Lock()
		ok, known := p.served[key]
		p.mu.Unlock()
		if !known {
			ok = p.serves(ctx, ip, host)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			p.mu.Lock()
			p.served[key] = ok
			p.mu.Unlock()
		}
		if !ok {
			continue
		}
		if conn, err := p.base(ctx, "tcp4", net.JoinHostPort(ip, port)); err == nil {
			return conn, nil
		}
	}
	return p.base(ctx, network, addr)
}
