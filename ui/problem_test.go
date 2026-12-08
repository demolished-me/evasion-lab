package main

import (
	"strings"
	"testing"
	"time"
)

func TestProblemVerdicts(t *testing.T) {
	services := []ServiceDiagnostic{
		{ID: "discord-api", Status: "ok"}, {ID: "discord-gateway", Status: "fail", Summary: "Нет ответа"},
		{ID: "instagram-web", Status: "ok"}, {ID: "telegram", Status: "ok"}, {ID: "telegram-web", Status: "ok"},
	}
	yt := YouTubeHealthView{Fresh: true, Phase: "healthy", MediaObserved: true, Checks: []YouTubeCheck{{Target: "site", OK: true}, {Target: "image", OK: false}}}
	logs := []LogLine{{Msg: "голос Discord: туннель готов, звук идёт через WARP"}, {Msg: "голос Discord: запасной туннель не поднялся, повтор позже"}}
	got := map[string]ProblemVerdict{}
	for _, v := range buildProblemVerdicts(true, []string{"instagram"}, services, yt, logs) {
		got[v.ID] = v
	}
	want := map[string]string{"discord": "fail", "discord-voice": "ok", "youtube": "fail", "instagram": "off", "threads": "off", "telegram": "ok"}
	for id, status := range want {
		if got[id].Status != status {
			t.Errorf("%s: %q, ожидалось %q (%s)", id, got[id].Status, status, got[id].Text)
		}
	}
	if !strings.Contains(got["youtube"].Text, "превью") {
		t.Errorf("YouTube должен назвать сбойную часть: %s", got["youtube"].Text)
	}
}

func TestVoiceVerdict(t *testing.T) {
	cases := []struct{ msg, status string }{
		{"голос Discord: туннель WARP не поднят, звук пока идёт напрямую", "fail"},
		{"голос Discord: сервер молчит и после переподключения, запасного туннеля нет", "fail"},
		{"голос Discord: включён сторонний VPN, туннель WARP опущен, звук идёт через VPN", "ok"},
		{"голос Discord: звук переведён на новый туннель", "ok"},
		{"голос Discord: канал WARP включён, жду запуск клиента", "unknown"},
	}
	for _, c := range cases {
		if s, _ := voiceVerdict(true, false, []LogLine{{Msg: "другое"}, {Msg: c.msg}}); s != c.status {
			t.Errorf("%q: %q, ожидалось %q", c.msg, s, c.status)
		}
	}
	if s, _ := voiceVerdict(false, false, nil); s != "unknown" {
		t.Error("без обхода голос не оценивается")
	}
}

func TestProblemReportHasVerdictsAndJournal(t *testing.T) {
	text := problemReportText("0.1.90", "x", time.Unix(0, 0), []ProblemVerdict{{Name: "YouTube", Status: "fail", Text: "Не отвечает: превью"}}, []DiagnosticItem{{Name: "Права администратора", Status: "Есть"}}, nil, []LogLine{{Msg: "строка журнала"}})
	for _, s := range []string{"YouTube", "СБОЙ", "Права администратора", "строка журнала"} {
		if !strings.Contains(text, s) {
			t.Errorf("в отчёте нет %q", s)
		}
	}
}
