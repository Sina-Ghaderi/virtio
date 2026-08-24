package eventfd

import (
	"testing"
	"time"
)

func TestCreateAndClose(t *testing.T) {
	efd, err := Create()
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}

	if efd.FD() <= 0 {
		t.Fatalf("expected valid file descriptor, got %d", efd.FD())
	}

	if err := efd.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
}

func TestNotifyAndWait(t *testing.T) {
	efd, err := Create()
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	defer efd.Close()

	if err := efd.Notify(); err != nil {
		t.Fatalf("Notify() failed: %v", err)
	}

	if err := efd.Wait(); err != nil {
		t.Fatalf("Wait() failed: %v", err)
	}
}

func TestConcurrentNotifyWait(t *testing.T) {
	efd, err := Create()
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	defer efd.Close()

	done := make(chan error, 1)

	go func() {
		done <- efd.Wait()
	}()

	// Give the goroutine time to enter Wait()
	time.Sleep(10 * time.Millisecond)

	if err := efd.Notify(); err != nil {
		t.Fatalf("Notify() failed: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Wait() returned error: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Wait() timed out waiting for Notify()")
	}
}

func TestMultipleNotifies(t *testing.T) {
	efd, err := Create()
	if err != nil {
		t.Fatalf("Create() failed: %v", err)
	}
	defer efd.Close()

	// Notify multiple times (eventfd accumulates the counter)
	for i := 0; i < 5; i++ {
		if err := efd.Notify(); err != nil {
			t.Fatalf("Notify() iteration %d failed: %v", i, err)
		}
	}

	// Single Wait reads and resets the accumulated 64-bit counter
	if err := efd.Wait(); err != nil {
		t.Fatalf("Wait() failed: %v", err)
	}
}

func TestInvalidFD_Errors(t *testing.T) {
	invalidEfd := EventFD{fd: -1}

	if err := invalidEfd.Notify(); err == nil {
		t.Error("expected error on Notify() with invalid fd, got nil")
	}

	if err := invalidEfd.Wait(); err == nil {
		t.Error("expected error on Wait() with invalid fd, got nil")
	}

	if err := invalidEfd.Close(); err == nil {
		t.Error("expected error on Close() with invalid fd, got nil")
	}
}
