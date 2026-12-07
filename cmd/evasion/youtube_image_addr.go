package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/fitting-1c/evasion/internal/hosts"
)

// Адрес превью YouTube.
//
// Бывает, что на адресе, который DNS отдаёт для i.ytimg.com, провайдер гасит
// соединение при любом приёме, хотя сам YouTube открывается. Превью отдают те
// же серверы Google, что и сайт, поэтому узел превью закрепляется в hosts за
// адресом, с которого картинка действительно скачалась. Блок снимается при
// остановке обхода.
const (
	youtubeImageHost    = "i.ytimg.com"
	youtubeImageBlockID = "youtube-image"
	youtubeImageURL     = "https://i.ytimg.com/vi/M7lc1UVf-VE/default.jpg"
)

// youtubeImageSources — узлы, чьи адреса пробуются для превью: сначала свои,
// затем адреса сайта, который в этой сети уже открывается.
var youtubeImageSources = []string{youtubeImageHost, "www.youtube.com", "youtube.com", "m.youtube.com", "www.google.com"}

type youtubePinKey struct{}

// youtubePinned возвращает адрес, на который проба обязана идти вместо DNS.
func youtubePinned(ctx context.Context, address string) string {
	ip, _ := ctx.Value(youtubePinKey{}).(string)
	if ip == "" {
		return address
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	return net.JoinHostPort(ip, port)
}

type youtubeImagePin struct {
	log    *slog.Logger
	lookup func(ctx context.Context, host string) []string
	// works скачивает превью через данный адрес при обеих формах рукопожатия.
	works func(ctx context.Context, ip string) bool
	apply func(ip string) error
	clear func()
}

func newYouTubeImagePin(p *youtubeMux, logger *slog.Logger) *youtubeImagePin {
	return &youtubeImagePin{
		log: logger,
		lookup: func(ctx context.Context, host string) []string {
			addrs, _ := net.DefaultResolver.LookupIP(ctx, "ip4", host)
			out := make([]string, 0, len(addrs))
			for _, addr := range addrs {
				out = append(out, addr.String())
			}
			sort.Strings(out)
			return out
		},
		works: func(ctx context.Context, ip string) bool {
			pinned := context.WithValue(ctx, youtubePinKey{}, ip)
			for pass := 0; pass < 2; pass++ {
				for _, short := range []bool{false, true} {
					if !p.probe(pinned, "active", "image", youtubeImageURL, short).OK {
						return false
					}
				}
			}
			return true
		},
		apply: applyYouTubeImageBlock,
		clear: clearYouTubeImageBlock,
	}
}

// pin ищет рабочий адрес превью и закрепляет его. false — такого адреса нет.
func (y *youtubeImagePin) pin(ctx context.Context) bool {
	seen := map[string]bool{}
	var tried []string
	for _, host := range youtubeImageSources {
		for _, ip := range y.lookup(ctx, host) {
			if seen[ip] {
				continue
			}
			seen[ip] = true
			if ctx.Err() != nil {
				return false
			}
			if !y.works(ctx, ip) {
				tried = append(tried, ip)
				continue
			}
			if err := y.apply(ip); err != nil {
				if y.log != nil {
					y.log.Warn("YouTube: рабочий адрес превью найден, но hosts закрыт для записи", "адрес", ip, "err", err)
				}
				return false
			}
			if y.log != nil {
				y.log.Info("YouTube: превью закреплены за адресом, с которого картинка скачалась",
					"узел", youtubeImageHost, "адрес", ip, "взят_у", host, "не_прошли", strings.Join(tried, ", "))
			}
			return true
		}
	}
	if y.log != nil {
		y.log.Warn("YouTube: превью не скачались ни с одного адреса", "не_прошли", strings.Join(tried, ", "))
	}
	return false
}

func editHostsBlock(edit func(*hosts.Hosts) (bool, error)) error {
	data, err := os.ReadFile(systemHostsPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	h := hosts.Parse(data)
	changed, err := edit(h)
	if err != nil || !changed {
		return err
	}
	return writeHostsInPlace(systemHostsPath, h.Render(), data)
}

func applyYouTubeImageBlock(ip string) error {
	err := editHostsBlock(func(h *hosts.Hosts) (bool, error) {
		return h.Apply(hosts.ManagedBlock{
			ID:      youtubeImageBlockID,
			Comment: []string{"Превью YouTube: адрес, с которого картинки доходят. Снимается при остановке обхода."},
			Entries: []hosts.Entry{{IP: ip, Host: youtubeImageHost}},
		})
	})
	if err == nil {
		_ = recordHostsBlockApplied(youtubeImageBlockID, []string{youtubeImageHost})
	}
	return err
}

func clearYouTubeImageBlock() {
	if editHostsBlock(func(h *hosts.Hosts) (bool, error) { return h.Remove(youtubeImageBlockID), nil }) == nil {
		_ = removeHostsBlockRecord(youtubeImageBlockID)
	}
}
