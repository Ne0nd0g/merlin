//go:build !linux

package main

import (
	"context"
	"fmt"
)

func runFIFO(context.Context, string, string) error {
	return fmt.Errorf("FIFO acceptance requires Linux")
}
