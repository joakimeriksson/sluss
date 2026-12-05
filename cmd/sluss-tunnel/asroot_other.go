//go:build !linux

package main

import "errors"

func dropToKept() error { return errors.New("only in a box (Linux)") }
