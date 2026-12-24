//go:build !linux

package main

import (
	"context"
	"errors"
)

func runTUN(context.Context, []string) error { return errors.New("tun: Linux only") }
