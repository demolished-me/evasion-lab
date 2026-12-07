package main

import (
	"testing"
	"time"
)

func TestVoiceFlowInjectsOnlyWhileServerIsSilent(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newVoiceFlowState(now)
	step := 20 * time.Millisecond
	// Сервер отвечает: подделок нет, сколько бы пакетов клиент ни отправил.
	for i := 0; i < 500; i++ {
		now = now.Add(step)
		if _, ok := s.outbound(now); ok {
			t.Fatal("decoys injected into a flow the server answers")
		}
		if got := s.inbound(now); got != "" {
			t.Fatalf("reply attributed to %q", got)
		}
	}
	// Сервер замолчал: по одной попытке на каждый способ, не чаще тишины.
	var tried []string
	var last time.Time
	for i := 0; i < 5000; i++ {
		now = now.Add(step)
		if r, ok := s.outbound(now); ok {
			if !last.IsZero() && now.Sub(last) < voiceFlowSilence {
				t.Fatalf("attempts %v apart", now.Sub(last))
			}
			tried, last = append(tried, r.name), now
		}
	}
	if len(tried) != len(s.recipes) {
		t.Fatalf("tried %v, want every one of %d recipes once", tried, len(s.recipes))
	}
	for _, name := range tried {
		if name == "plain" {
			t.Fatal("plain recipe has nothing to inject")
		}
	}
}

func TestVoiceFlowKeepsRecipeThatWokeServer(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newVoiceFlowState(now)
	attempt := func() string {
		for i := 0; i < 1000; i++ {
			now = now.Add(20 * time.Millisecond)
			if r, ok := s.outbound(now); ok {
				return r.name
			}
		}
		t.Fatal("no attempt")
		return ""
	}
	attempt()
	second := attempt()
	if got := s.inbound(now); got != second {
		t.Fatalf("reply attributed to %q, want %q", got, second)
	}
	if got := attempt(); got != second {
		t.Fatalf("after new silence tried %q, want the recipe that worked %q", got, second)
	}
}
