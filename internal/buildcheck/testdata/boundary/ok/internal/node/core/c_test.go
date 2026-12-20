package core

import (
	"github.com/ryanthedev/lochness/internal/kernel/clock"
	"testing"
	"testing/synctest"
	"time"
)

func TestSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_ = clock.NewFake(time.Time{})
		time.Sleep(time.Second)
	})
}
