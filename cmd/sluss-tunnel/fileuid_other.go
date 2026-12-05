//go:build !unix

package main

import "os"

func fileUID(os.FileInfo) (uint32, bool) { return 0, false }
