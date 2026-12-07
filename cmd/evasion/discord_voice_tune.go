package main

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/internal/capture"
	"github.com/fitting-1c/evasion/internal/discordvoice"
	"github.com/fitting-1c/evasion/internal/packet"
)

// voiceRecipe — один способ открыть голосовой UDP-поток Discord. Какой из них
// проходит, зависит от провайдера, поэтому способ не задан жёстко, а
// подбирается по ответам сервера на запрос IP discovery.
type voiceRecipe struct {
	name    string
	covers  bool // настоящие QUIC Initial к постороннему сайту перед запросом
	ttl     bool // подделки с коротким TTL
	badsum  bool // подделки с битой суммой UDP
	payload voicePayload
	repeats int
}

var voiceRecipes = []voiceRecipe{
	{name: "cover+ttl+badsum", covers: true, ttl: true, badsum: true, repeats: voiceDecoyRepeats},
	{name: "ttl+badsum", ttl: true, badsum: true, repeats: voiceDecoyRepeats},
	{name: "cover", covers: true, repeats: voiceDecoyRepeats},
	{name: "ttl-quic", ttl: true, payload: voicePayloadQUIC, repeats: voiceDecoyRepeats},
	{name: "badsum-quic", badsum: true, payload: voicePayloadQUIC, repeats: voiceDecoyRepeats},
	{name: "cover-2", covers: true, repeats: 2},
	// Без приёмов: если поток режется из-за самих подделок.
	{name: "plain"},
}

const (
	// voiceTuneMisses — столько запросов подряд без ответа сервера, после
	// которых берётся следующий способ.
	voiceTuneMisses = 3
	// voiceTuneReplyWait — сколько ждать ответа на запрос, прежде чем считать
	// его неотвеченным.
	voiceTuneReplyWait = 400 * time.Millisecond
)

var voiceRecipePath = filepath.Join(defaultStateDir, "voice-recipe.txt")

// voiceTuner ведёт подбор способа. Принадлежит циклу десинка голоса и не
// синхронизируется.
type voiceTuner struct {
	path     string
	current  int
	pending  int       // запросов без ответа на текущем способе
	lastSent time.Time // когда ушёл последний запрос
	answered bool      // на текущем способе ответ приходил
	requests int
	replies  int
	changes  int
}

func newVoiceTuner(path string) *voiceTuner {
	t := &voiceTuner{path: path}
	if data, err := os.ReadFile(path); err == nil {
		name := strings.TrimSpace(string(data))
		for i, r := range voiceRecipes {
			if r.name == name {
				t.current = i
			}
		}
	}
	return t
}

func (t *voiceTuner) recipe() voiceRecipe { return voiceRecipes[t.current] }

// request отмечает исходящий запрос и возвращает способ для него. changed —
// способ только что сменился.
func (t *voiceTuner) request(now time.Time) (recipe voiceRecipe, changed bool) {
	t.requests++
	if t.pending >= voiceTuneMisses && now.Sub(t.lastSent) >= voiceTuneReplyWait {
		t.current = (t.current + 1) % len(voiceRecipes)
		t.pending, t.answered = 0, false
		t.changes++
		changed = true
	}
	t.pending++
	t.lastSent = now
	return t.recipe(), changed
}

// reply отмечает ответ сервера. first — первый ответ на текущем способе.
func (t *voiceTuner) reply() (first bool) {
	t.replies++
	t.pending = 0
	if t.answered {
		return false
	}
	t.answered = true
	if t.path != "" {
		_ = os.MkdirAll(filepath.Dir(t.path), 0o755)
		_ = os.WriteFile(t.path, []byte(t.recipe().name+"\n"), 0o644)
	}
	return true
}

// buildVoiceRecipe собирает пакеты для запроса pkt: подделки способа, затем
// сам запрос. Сорвавшаяся сборка подделки её пропускает, запрос уходит всегда.
func buildVoiceRecipe(pkt capture.Packet, r voiceRecipe, ttl uint8) []capture.Packet {
	var out []capture.Packet
	if r.covers {
		out = append(out, buildVoiceCovers(pkt, r.repeats)...)
	}
	if r.ttl || r.badsum {
		if payload, _, ok := voiceUDPPayload(pkt); ok {
			fake := voiceFakePayload(len(payload), r.payload)
			add := func(fool discordvoice.Fooling, ttl uint8) {
				for range r.repeats {
					if decoy, err := discordvoice.BuildDecoy(pkt.Data, fool, ttl, fake); err == nil {
						out = append(out, capture.Packet{Data: decoy, Dir: pkt.Dir, Reinject: pkt.Reinject})
					}
				}
			}
			if r.ttl {
				add(discordvoice.FoolTTL, ttl)
			}
			if r.badsum {
				add(discordvoice.FoolBadChecksum, voiceBadsumTTL)
			}
		}
	}
	return append(out, pkt)
}

func voiceUDPPayload(pkt capture.Packet) (payload []byte, srcPort uint16, ok bool) {
	d, err := packet.Dissect(pkt.Data)
	if err != nil || d.Protocol != packet.ProtoUDP {
		return nil, 0, false
	}
	u, ok := d.UDP(pkt.Data)
	if !ok {
		return nil, 0, false
	}
	payload, ok = d.Payload(pkt.Data)
	return payload, u.SrcPort(), ok
}

// isDiscordVoiceReply сообщает, что входящая датаграмма — ответ голосового
// сервера Discord: ответ IP discovery либо ответ STUN с порта медиа.
func isDiscordVoiceReply(pkt capture.Packet) bool {
	payload, srcPort, ok := voiceUDPPayload(pkt)
	if !ok {
		return false
	}
	if discordvoice.IsIPDiscovery(payload) && !discordvoice.IsIPDiscoveryRequest(payload) {
		return true
	}
	return isVoiceMediaPort(srcPort) && len(payload) >= 20 && payload[4] == 0x21 && payload[5] == 0x12 && payload[6] == 0xA4 && payload[7] == 0x42
}
