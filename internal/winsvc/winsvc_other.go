//go:build !windows

package winsvc

import (
	"context"
	"errors"
	"os"
)

var errWindows = errors.New("services are supported on Windows only; use run instead")

func DefaultDataDir() string { return "data" }

func SecureDir(dir string) error { return os.MkdirAll(dir, 0o700) }

func IsService() bool { return false }

func Run(func(context.Context, func()) error) error { return errWindows }
func Install(string) error                          { return errWindows }
func Uninstall() error                              { return errWindows }
func Start() error                                  { return errWindows }
func Stop() error                                   { return errWindows }
