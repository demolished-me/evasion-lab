package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fitting-1c/evasion/internal/albion"
	"github.com/fitting-1c/evasion/internal/enginelock"
	"github.com/fitting-1c/evasion/internal/gamefilter"
	"github.com/fitting-1c/evasion/internal/gameproxy"
	"github.com/fitting-1c/evasion/internal/tunnel"
)

// albionRouteLock — замок на устройство WARP игры: его держит тот, кто ведёт
// маршрут.
const albionRouteLock = "albion-route.lock"

const (
	albionRegisterRetry    = 2 * time.Minute
	albionRegisterRetryMax = 30 * time.Minute
	albionRouteRetry       = 5 * time.Second  // пауза после неудачного подъёма туннеля
	albionRouteCheck       = 15 * time.Second // плановая проверка UDP через туннель
	albionRouteStall       = 2 * time.Second  // столько клиент шлёт без ответов до внеплановой проверки
	albionRouteRecheck     = 3 * time.Second  // не чаще, пока туннель жив, а молчит сервер
	albionRouteProbe       = 1200 * time.Millisecond
	albionRouteIdle        = time.Minute
)

// albionRouteCommand держит маршрут Albion Online: UDP клиента к серверам
// регионов, недоступных напрямую, идёт через туннель WARP, остальной трафик
// игры и машины не меняется. Туннель живёт, только пока запущен клиент.
func albionRouteCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("albion-route", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir, "каталог состояния (устройство WARP)")
	stdinStop := fs.Bool("stop-on-stdin-eof", false, "штатно остановиться, когда закроется stdin")
	jsonOut := fs.Bool("json", false, "машинно-читаемый журнал")
	var exes gameTargets
	fs.Var(&exes, "exe", "полный путь к exe клиента, если он не найден сам; можно повторять")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		return errors.New("маршрут Albion доступен только в Windows")
	}
	if ok, checked := elevated(); checked && !ok {
		return errors.New("нужны права администратора: запустите cmd от имени администратора")
	}
	if *stdinStop {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			cancel()
		}()
	}
	return runAlbionRoute(ctx, *stateDir, exes, newLogger(os.Stderr, *jsonOut))
}

// runAlbionRoute ждёт клиент Albion и ведёт его маршрут, пока жив ctx. Его же
// запускает основной обход: игроку не нужна отдельная команда.
func runAlbionRoute(ctx context.Context, dir string, exes []string, logger *slog.Logger) error {
	lock, err := acquireStateLock(dir, albionRouteLock, "albion-route", 0)
	if err != nil {
		return err
	}
	defer lock.Release()

	logger.Info("маршрут Albion включён: жду запуск клиента")
	registerWait := albionRegisterRetry
	for ctx.Err() == nil {
		images := albionRunning(exes)
		if len(images) == 0 {
			albionSleep(ctx, 2*time.Second)
			continue
		}
		logger.Info("маршрут Albion: найден клиент", "exe", images[0])
		err := warpUDPSession(ctx, albionWARPRoute(dir, exes, images), logger)
		switch {
		case err == nil:
			registerWait = albionRegisterRetry
		case errors.Is(err, errWARPRegister):
			// Узел регистрации входит в радиус обхода: частые попытки сдвигали
			// бы ротацию стратегий остальных сервисов.
			logger.Warn("маршрут Albion: устройство WARP не зарегистрировано, Europe и Asia пока недоступны", "err", err, "повтор_через", registerWait.String())
			albionSleep(ctx, registerWait)
			registerWait = min(2*registerWait, albionRegisterRetryMax)
		default:
			logger.Warn("маршрут Albion: повтор после ошибки", "err", err, "через", albionRouteRetry.String())
			albionSleep(ctx, albionRouteRetry)
		}
	}
	return nil
}

// startAlbionRoute запускает маршрут рядом с основным обходом. Его отказ
// обход не останавливает. Возвращает функцию ожидания остановки.
func startAlbionRoute(ctx context.Context, dir string, logger *slog.Logger) func() {
	if runtime.GOOS != "windows" {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Замок может временно держать диагностика (albion-watch --warp) или
		// отдельный albion-route: ждём, пока он освободится, а не сдаёмся.
		warned := false
		for ctx.Err() == nil {
			err := runAlbionRoute(ctx, dir, nil, logger)
			if !errors.Is(err, enginelock.ErrConflict) {
				if err != nil {
					logger.Warn("маршрут Albion не запущен; основной обход продолжает работать", "err", err)
				}
				return
			}
			if !warned {
				warned = true
				logger.Warn("маршрут Albion занят другим процессом evasion; включится сам, когда тот завершится", "err", err)
			}
			albionSleep(ctx, albionRouteRetry)
		}
	}()
	return func() { <-done }
}

// albionRunning возвращает запущенные процессы клиента; заданные вручную exe
// считаются запущенными, пока жив хотя бы один процесс с таким именем.
func albionRunning(exes []string) []string {
	if len(exes) == 0 {
		return gamefilter.RunningImages(albion.ClientExecutables()...)
	}
	names := make([]string, len(exes))
	for i, exe := range exes {
		names[i] = filepath.Base(exe)
	}
	return gamefilter.RunningImages(names...)
}

func albionSleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// albionProbe проверяет UDP через туннель двумя короткими попытками: одна
// потерянная датаграмма не должна приводить к смене туннеля.
func albionProbe(ctx context.Context, tn albionTunnel) error {
	var err error
	for range 2 {
		probe, done := context.WithTimeout(ctx, albionRouteProbe)
		err = tn.ProbeUDP(probe)
		done()
		if err == nil || ctx.Err() != nil {
			return nil
		}
	}
	return err
}

// errWARPYield — канал опущен, потому что его потоки должны идти своим путём.
var errWARPYield = errors.New("канал уступил стороннему VPN")

// warpUDPRoute описывает UDP-канал одного приложения через WARP: чьи потоки
// и к каким адресам в него уходят. Остальной трафик машины канал не трогает.
type warpUDPRoute struct {
	label   string // начало строк журнала: «маршрут Albion»
	ready   string // что пошло через туннель
	moved   string // что переведено на новый туннель
	options gamefilter.Options
	running func() []string
	open    func(context.Context, *slog.Logger) (*tunnel.Tunnel, error)
	route   func(netip.Addr) bool
	filter  string
	// priority — приоритет перехвата; нулевой — как у игрового канала.
	priority int16
	// carried вызывается, когда потоки начали идти через туннель или туннель
	// сменился: внешний адрес клиента стал другим.
	carried func()
	// yield сообщает, что канал пора опустить: потоки приложения должны идти
	// своим путём (включён сторонний VPN). nil — канал не уступает.
	yield func() bool
}

func albionWARPRoute(dir string, exes, images []string) warpUDPRoute {
	return warpUDPRoute{
		label:   "маршрут Albion",
		ready:   "туннель готов, недоступные регионы идут через WARP",
		moved:   "потоки игры переведены на новый туннель",
		options: gamefilter.Options{Mode: "strong", Protocol: "udp", Executables: mergeImages(exes, albionDesyncTargets(images))},
		running: func() []string { return albionRunning(exes) },
		open: func(ctx context.Context, logger *slog.Logger) (*tunnel.Tunnel, error) {
			return openAlbionWARP(ctx, dir, logger)
		},
		route:  albionTunneled,
		filter: albionRouteFilter(),
	}
}

// warpUDPSession ведёт один запуск клиента: поднимает туннель и держит
// канал, пока клиент не закрыт. Если туннель перестал отвечать, новый
// поднимается рядом, а потоки клиента переводятся на него без закрытия.
func warpUDPSession(ctx context.Context, r warpUDPRoute, logger *slog.Logger) error {
	targets := r.options.Executables
	o := r.options
	if err := o.Validate(); err != nil && !o.System {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	first, err := r.open(ctx, logger)
	if err != nil {
		return fmt.Errorf("WARP недоступен: %w", err)
	}
	link := newAlbionLink(first)
	defer link.close()
	bridge, err := gameproxy.Start(ctx, gameproxy.Options{UDP: true, Owner: gamefilter.NewOwners(o), Route: r.route, ListenUDP: link.ListenUDP, Filter: r.filter, Priority: r.priority})
	if err != nil {
		return err
	}
	defer bridge.Close()
	logger.Info(r.label+": "+r.ready, "пир", first.Endpoint())
	if r.carried != nil {
		r.carried()
	}

	type reopened struct {
		tn  *tunnel.Tunnel
		err error
	}
	var (
		reopening chan reopened
		lostAt    time.Time
		retryAt   time.Time
	)
	reopen := func() {
		ch := make(chan reopened, 1)
		reopening = ch
		go func() {
			tn, err := r.open(ctx, logger)
			ch <- reopened{tn, err}
		}()
	}
	defer func() {
		if reopening != nil {
			cancel()
			if r := <-reopening; r.tn != nil {
				_ = r.tn.Close()
			}
		}
	}()

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	seen, probed := time.Now(), time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-bridge.Done():
			if err := bridge.Err(); err != nil {
				return err
			}
			return errors.New("сетевой контур канала остановился")
		case res := <-reopening:
			reopening = nil
			if res.err != nil {
				if ctx.Err() != nil {
					return nil
				}
				logger.Warn(r.label+": туннель не поднялся, повтор", "err", res.err)
				retryAt = time.Now().Add(albionRouteRetry)
				continue
			}
			replayed := link.swap(res.tn)
			probed = time.Now()
			if r.carried != nil {
				r.carried()
			}
			logger.Info(r.label+": "+r.moved, "пир", res.tn.Endpoint(), "без_связи_мс", time.Since(lostAt).Milliseconds(), "повторено_пакетов", replayed)
		case <-tick.C:
			if r.yield != nil && r.yield() {
				return errWARPYield
			}
			running := r.running()
			if len(running) > 0 {
				seen = time.Now()
			} else if time.Since(seen) >= albionRouteIdle {
				logger.Info(r.label + ": клиент закрыт, туннель опущен")
				return nil
			}
			known := func(image string) bool {
				return slices.ContainsFunc(targets, func(t string) bool { return strings.EqualFold(t, image) })
			}
			if slices.ContainsFunc(running, func(image string) bool { return !known(image) }) {
				logger.Info(r.label + ": найден клиент по новому пути, перезапуск канала")
				return nil
			}
			if reopening != nil {
				continue
			}
			if !retryAt.IsZero() {
				if time.Now().After(retryAt) {
					retryAt = time.Time{}
					reopen()
				}
				continue
			}
			since := time.Since(probed)
			if since < albionRouteCheck && !(link.stalled(albionRouteStall) && since >= albionRouteRecheck) {
				continue
			}
			stalledAt := time.Now()
			err := albionProbe(ctx, link.tunnel())
			probed = time.Now()
			if err == nil {
				link.rearm()
				continue
			}
			lostAt = stalledAt
			logger.Warn(r.label+": туннель перестал отвечать, поднимаю новый", "err", err)
			reopen()
		}
	}
}
