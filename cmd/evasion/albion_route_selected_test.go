package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAlbionSelected(t *testing.T) {
	if !albionSelected("") {
		t.Fatal("без списка маршрут работает как раньше")
	}
	file := filepath.Join(t.TempDir(), "game-filter.json")
	if albionSelected(file) {
		t.Fatal("нет файла — игра не выбрана")
	}
	write := func(body string) {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"executables":["C:\\Games\\Other\\game.exe"]}`)
	if albionSelected(file) {
		t.Fatal("другая игра не включает маршрут Albion")
	}
	write(`{"executables":["C:\\Games\\Other\\game.exe","D:\\Albion\\game\\albion-online.EXE"]}`)
	if !albionSelected(file) {
		t.Fatal("Albion в списке, маршрут должен работать")
	}
}
