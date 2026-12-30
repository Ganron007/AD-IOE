package cli

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// WaitDuration waits for d, or indefinitely when d <= 0. It returns early on
// SIGINT/SIGTERM and always stops the signal notification before returning.
func WaitDuration(d time.Duration) {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	if d <= 0 {
		<-signals
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-signals:
	case <-timer.C:
	}
}
