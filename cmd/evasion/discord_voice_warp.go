package main

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"time"

	"github.com/fitting-1c/evasion/internal/enginelock"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// Звук Discord идёт по UDP на голосовые серверы напрямую. Когда провайдер
// глушит этот поток при любом способе его открытия, UDP клиента Discord
// уходит через туннель WARP — так же, как игровой UDP Albion. Страницы, чат,
// обновления и управляющие соединения голоса остаются на обычном пути под
// обход, остальной трафик машины канал не трогает.
const (
	// Отдельное устройство WARP: с общим ключом туннели голоса и игры
	// отбирали бы сессию друг у друга.
	discordVoiceWARPStateFile   = "warp-discord-voice.json"
	discordVoiceWARPProfileFile = "discord-voice-warp-profile"
	discordVoiceWARPLock        = "discord-voice-route.lock"
	// В канал попадает только UDP к портам голосовых серверов Discord, и из
	// него — только потоки самого клиента Discord. Прочий UDP машины канал не
	// видит вовсе.
	discordVoiceWARPFilter = "udp and " + voiceMediaPorts
	// Ниже игрового фильтра (100): игра на тех же портах сначала проходит
	// свой фильтр. Выше десинка голоса (0): звук клиента уходит в туннель
	// раньше, чем к нему применились бы подделки.
	discordVoiceWARPPriority = 50
)

// discordVoiceClients — исполняемые файлы клиента Discord.
var discordVoiceClients = []string{"Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "DiscordDevelopment.exe"}

func discordVoiceWARPRoute(dir string, images []string) warpUDPRoute {
	return warpUDPRoute{
		label:   "голос Discord",
		ready:   "туннель готов, звук идёт через WARP",
		moved:   "звук переведён на новый туннель",
		options: gamefilter.Options{Mode: "strong", Protocol: "udp", Executables: images, System: true},
		running: func() []string { return gamefilter.SystemImages(discordVoiceClients...) },
		open: func(ctx context.Context, logger *slog.Logger) (*tunnel.Tunnel, error) {
			return openUDPWARP(ctx, dir, discordVoiceWARPStateFile, discordVoiceWARPProfileFile, logger)
		},
		filter:   discordVoiceWARPFilter,
		priority: discordVoiceWARPPriority,
		// Голосовой сервер запомнил внешний адрес клиента по прежнему пути:
		// клиент должен открыть голосовой поток заново, уже из туннеля.
		carried: func() {
			if reconnect := voiceReconnect.Load(); reconnect != nil {
				(*reconnect)()
			}
		},
	}
}

func runDiscordVoiceWARP(ctx context.Context, dir string, logger *slog.Logger) error {
	lock, err := acquireStateLock(dir, discordVoiceWARPLock, "discord-voice-route", 0)
	if err != nil {
		return err
	}
	defer lock.Release()

	logger.Info("голос Discord: канал WARP включён, жду запуск клиента")
	registerWait := albionRegisterRetry
	for ctx.Err() == nil {
		images := gamefilter.SystemImages(discordVoiceClients...)
		if len(images) == 0 {
			albionSleep(ctx, 2*time.Second)
			continue
		}
		err := warpUDPSession(ctx, discordVoiceWARPRoute(dir, images), logger)
		switch {
		case err == nil:
			registerWait = albionRegisterRetry
		case errors.Is(err, errWARPRegister):
			logger.Warn("голос Discord: устройство WARP не зарегистрировано, звук пока идёт напрямую", "err", err, "повтор_через", registerWait.String())
			albionSleep(ctx, registerWait)
			registerWait = min(2*registerWait, albionRegisterRetryMax)
		default:
			logger.Warn("голос Discord: туннель WARP не поднят, звук пока идёт напрямую", "err", err, "повтор_через", albionRouteRetry.String())
			albionSleep(ctx, albionRouteRetry)
		}
	}
	return nil
}

// startDiscordVoiceWARP запускает канал рядом с основным обходом. Его отказ
// обход не останавливает. Возвращает функцию ожидания остановки.
func startDiscordVoiceWARP(ctx context.Context, dir string, logger *slog.Logger) func() {
	if runtime.GOOS != "windows" {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			err := runDiscordVoiceWARP(ctx, dir, logger)
			if !errors.Is(err, enginelock.ErrConflict) {
				if err != nil {
					logger.Warn("голос Discord: канал WARP не запущен; основной обход продолжает работать", "err", err)
				}
				return
			}
			albionSleep(ctx, albionRouteRetry)
		}
	}()
	return func() { <-done }
}
