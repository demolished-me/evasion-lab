package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/core"
	"github.com/fitting-1c/evasion/internal/hops"
	"github.com/fitting-1c/evasion/internal/packet"
	"github.com/fitting-1c/evasion/internal/windivert"
)

// После ответа на IP discovery клиент ведёт по тому же потоку звук. Провайдер
// может пропустить открытие потока и душить сам звук, поэтому поток
// наблюдается дальше: если от сервера ничего не приходит, перед очередным
// пакетом клиента заново идут подделки, каждый раз другим способом.
const (
	voiceFlowSilence = 2 * time.Second  // тишина от сервера, после которой идут подделки
	voiceFlowMinOut  = 20               // и не меньше стольких пакетов клиента за это время
	voiceFlowIdle    = 45 * time.Second // поток без пакетов клиента снимается с наблюдения
	voiceFlowReport  = 10 * time.Second
	voiceFlowMax     = 4
)

// voiceFlowState — решение по одному потоку. Принадлежит циклу потока.
type voiceFlowState struct {
	recipes  []voiceRecipe
	next     int
	out, in  int
	outQuiet int       // пакетов клиента с последнего пакета сервера
	lastIn   time.Time // последний пакет сервера либо последняя попытка
	tried    string    // способ последней попытки, пока сервер молчит
}

func newVoiceFlowState(now time.Time) *voiceFlowState {
	s := &voiceFlowState{lastIn: now}
	for _, r := range voiceRecipes {
		if r.covers || r.ttl || r.badsum {
			s.recipes = append(s.recipes, r)
		}
	}
	return s
}

// outbound учитывает пакет клиента. ok — перед ним нужны подделки способа r.
func (s *voiceFlowState) outbound(now time.Time) (r voiceRecipe, ok bool) {
	s.out++
	s.outQuiet++
	if s.outQuiet < voiceFlowMinOut || now.Sub(s.lastIn) < voiceFlowSilence || s.next >= len(s.recipes) {
		return voiceRecipe{}, false
	}
	r = s.recipes[s.next]
	s.next++
	s.outQuiet, s.lastIn, s.tried = 0, now, r.name
	return r, true
}

// inbound учитывает пакет сервера. Возвращает способ, после которого сервер
// заговорил, либо пустую строку.
func (s *voiceFlowState) inbound(now time.Time) string {
	s.in++
	s.outQuiet, s.lastIn = 0, now
	tried := s.tried
	s.tried = ""
	if tried != "" {
		// Способ помог: при новой тишине круг начинается с него же.
		s.next--
	}
	return tried
}

type voiceFlows struct {
	ctx    context.Context
	logger *slog.Logger
	open   func(filter string) (quicCapture, error)

	mu     sync.Mutex
	active map[netip.AddrPort]func()
}

func newVoiceFlows(ctx context.Context, logger *slog.Logger) *voiceFlows {
	return &voiceFlows{ctx: ctx, logger: logger, active: make(map[netip.AddrPort]func()),
		open: func(filter string) (quicCapture, error) { return windivert.Open(filter) }}
}

// voiceReplySource возвращает адрес сервера, приславшего ответ IP discovery.
func voiceReplySource(pkt capture.Packet) (netip.AddrPort, bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoUDP {
		return netip.AddrPort{}, false
	}
	u, ok := d.UDP(pkt.Data)
	addr := packetSrcIP(pkt.Data, d)
	if !ok || !addr.Is4() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, u.SrcPort()), true
}

// Watch берёт под наблюдение поток звука к серверу server.
func (f *voiceFlows) Watch(server netip.AddrPort) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.active[server]; ok || len(f.active) >= voiceFlowMax || f.ctx.Err() != nil {
		return
	}
	filter := fmt.Sprintf("udp and ((outbound and ip.DstAddr == %s and udp.DstPort == %d) or (inbound and ip.SrcAddr == %s and udp.SrcPort == %d)) and not impostor",
		server.Addr(), server.Port(), server.Addr(), server.Port())
	handle, err := f.open(filter)
	if err != nil {
		f.logger.Warn("поток звука Discord: наблюдение не запущено", "адрес", server.String(), "ошибка", err)
		return
	}
	var lastOut atomic.Int64
	lastOut.Store(time.Now().UnixNano())
	stop := startPacketCapture(f.ctx, handle, func(ctx context.Context) {
		runVoiceFlow(ctx, handle, server, &lastOut, f.logger)
	})
	f.active[server] = stop
	go func() {
		tick := time.NewTicker(voiceFlowIdle / 3)
		defer tick.Stop()
		for f.ctx.Err() == nil && time.Since(time.Unix(0, lastOut.Load())) < voiceFlowIdle {
			<-tick.C
		}
		stop()
		f.mu.Lock()
		delete(f.active, server)
		f.mu.Unlock()
	}()
}

func runVoiceFlow(ctx context.Context, conn quicConn, server netip.AddrPort, lastOut *atomic.Int64, logger *slog.Logger) {
	state := newVoiceFlowState(time.Now())
	lastReport := time.Now()
	logger.Info("поток звука Discord: наблюдение запущено", "адрес", server.String())
	defer func() {
		logger.Info("поток звука Discord: наблюдение снято", "адрес", server.String(), "пакетов_клиента", state.out, "пакетов_сервера", state.in)
	}()
	for {
		pkt, err := conn.Recv()
		if err != nil {
			return
		}
		now := time.Now()
		pkts := []capture.Packet{pkt}
		if pkt.Dir == core.DirectionInbound {
			if recipe := state.inbound(now); recipe != "" {
				logger.Info("поток звука Discord: сервер заговорил после подделок", "способ", recipe, "адрес", server.String())
			}
		} else {
			lastOut.Store(now.UnixNano())
			if recipe, ok := state.outbound(now); ok {
				pkts = buildVoiceRecipe(pkt, recipe, hops.Default.FakeTTL(server.Addr(), 1, voiceDecoyTTL))
				logger.Info("поток звука Discord: сервер молчит, перед пакетом клиента идут подделки",
					"способ", recipe.name, "адрес", server.String(), "пакетов_клиента", state.out, "пакетов_сервера", state.in)
			}
		}
		for _, p := range pkts {
			if err := conn.Send(p); err != nil {
				logger.Warn("поток звука Discord: пакет не отправлен", "ошибка", err)
			}
		}
		if now.Sub(lastReport) >= voiceFlowReport {
			logger.Info("поток звука Discord: сводка", "адрес", server.String(), "пакетов_клиента", state.out, "пакетов_сервера", state.in)
			lastReport = now
		}
		if ctx.Err() != nil {
			return
		}
	}
}
