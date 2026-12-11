package unit

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/pades"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-sealing/pkg/sealerr"
)

// holdingAugmenter blocks every Extend until release is closed.
type holdingAugmenter struct {
	entered atomic.Int32
	release chan struct{}
}

func (h *holdingAugmenter) Extend(ctx context.Context, _ []byte) ([]byte, error) {
	h.entered.Add(1)
	select {
	case <-h.release:
	case <-ctx.Done():
	}
	return nil, errors.New("held augmenter")
}

// WithMaxConcurrentSeals: a call over the limit waits for a slot and gives up
// with reason timeout when its context ends, without touching the key service
// or the TSA; a freed slot is used again.
func TestPDF_ConcurrencyLimit(t *testing.T) {
	t.Parallel()
	h := &holdingAugmenter{release: make(chan struct{})}
	e := newSealEnv(t, sealEnvOpts{augment: h, options: []pades.Option{pades.WithMaxConcurrentSeals(1)}})
	first := make(chan error, 1)
	go func() { _, err := e.seal(approval(t)); first <- err }()
	for h.entered.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	signed := len(e.bao.SignRequests())

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	got, err := e.sealer.SealPDF(ctx, tenantT, approval(t))
	wantNoOutput(t, got, err)
	wantReason(t, err, sealerr.ErrSealingUnavailable, sealerr.ReasonTimeout)
	if n := len(e.bao.SignRequests()); n != signed || h.entered.Load() != 1 {
		t.Fatalf("the refused call did work: %d sign requests (was %d), %d augmenter calls", n, signed, h.entered.Load())
	}

	close(h.release)
	if err := <-first; err == nil {
		t.Fatal("the held call succeeded")
	}
	if _, err := e.seal(approval(t)); err == nil || h.entered.Load() != 2 {
		t.Fatalf("the freed slot was not used: %v, %d", err, h.entered.Load())
	}
}

// A limit below 1 removes the bound.
func TestPDF_NoConcurrencyLimit(t *testing.T) {
	t.Parallel()
	h := &holdingAugmenter{release: make(chan struct{})}
	e := newSealEnv(t, sealEnvOpts{augment: h, options: []pades.Option{pades.WithMaxConcurrentSeals(-1)}})
	done := make(chan struct{}, 2)
	for range 2 {
		go func() { _, _ = e.seal(approval(t)); done <- struct{}{} }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.entered.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if h.entered.Load() != 2 {
		t.Fatalf("only %d calls ran at once", h.entered.Load())
	}
	close(h.release)
	<-done
	<-done
}

// A PDF the augmenter would refuse once signed is refused before the key
// service and the TSA are called (the augmenter's limit is Augment.MaxBytes).
func TestPDF_RefusedBeforeSigningWhenTooLargeForTheAugmenter(t *testing.T) {
	t.Parallel()
	in := approval(t)
	e := newSealEnv(t, sealEnvOpts{augment: &sizedAugmenter{max: int64(len(in.PDF)) + 1024}})
	got, err := e.seal(in)
	wantNoOutput(t, got, err)
	wantReason(t, err, sealerr.ErrInvalidInput, sealerr.ReasonInvalidInput)
	if len(e.bao.SignRequests()) != 0 || e.tsa.Requests() != 0 {
		t.Fatal("something was signed or stamped")
	}
}

type sizedAugmenter struct{ max int64 }

func (s *sizedAugmenter) Extend(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("must not be called")
}
func (s *sizedAugmenter) MaxRequestBytes() int64 { return s.max }
