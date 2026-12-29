package app

import (
	"errors"
	"log"
	"os"
	"sync"
	"time"
)

// Keeper runs the application for the service manager of Windows
type Keeper struct {
	Options Options

	mu      sync.Mutex
	app     *App
	stopped bool
}

// Start starts the application. The service is often installed while the program
// is still open in a window. Then it waits until that window is closed.
func (k *Keeper) Start() error {
	err := k.try()
	if errors.Is(err, ErrRunning) {
		log.Printf("[Main] %v in another window. The service takes over as soon as that one is closed.", err)
		go k.takeOver()
		return nil
	}
	if err != nil {
		log.Printf("[Main] %v", err)
	}
	return err
}

func (k *Keeper) try() (err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.stopped {
		k.app, err = Start(k.Options)
	}
	return err
}

func (k *Keeper) takeOver() {
	err := ErrRunning
	for errors.Is(err, ErrRunning) {
		time.Sleep(time.Second)
		err = k.try()
	}
	if err != nil {
		log.Printf("[Main] %v", err)
		os.Exit(1) // the service manager starts it again
	}
}

// Stop stops the application or the waiting
func (k *Keeper) Stop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.stopped = true
	if k.app != nil {
		k.app.Stop()
	}
}
