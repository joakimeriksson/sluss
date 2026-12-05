//go:build !linux

package main

import (
	"errors"
	"runtime"
)

func boxInit() error {
	return errors.New("init configures a Linux box's network; this is " + runtime.GOOS)
}
