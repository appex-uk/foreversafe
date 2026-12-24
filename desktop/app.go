package main

import (
	"context"
	"errors"
	"strings"

	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App struct
type App struct {
	ctx context.Context
}

// NewApp creates a new App application struct
func NewApp() *App {
	return &App{}
}

// startup is called when the app starts. The context is saved
// so we can call the runtime methods
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
}

func (a *App) shutdown(context.Context) {
}

// SaveFile saves already-prepared bytes to a destination chosen by the user.
// It returns false when the user cancels the dialog.
func (a *App) SaveFile(name string, data []byte) (bool, error) {
	return saveFile(name, data, func(name string) (string, error) {
		return runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
			Title:           "Save file",
			DefaultFilename: name,
		})
	})
}

func saveFile(name string, data []byte, choose func(string) (string, error)) (bool, error) {
	name = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r < 32 || r == 127 {
			return '_'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." {
		return false, errors.New("invalid file name")
	}
	if len(data) > storage.MaxSize {
		return false, storage.ErrTooLarge
	}
	path, err := choose(name)
	if err != nil || path == "" {
		return false, err
	}
	if err := (storage.File{Path: path}).Write(data); err != nil {
		return false, err
	}
	return true, nil
}
