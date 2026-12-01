// Package bus fans live telemetry messages out to WebSocket clients.
// In-memory by default; set REDIS_URL for multi-instance fan-out.
package bus

import (
	"context"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type Bus interface {
	Publish(msg []byte)
	Subscribe(ctx context.Context) <-chan []byte
	Close()
}

/* --------------------------- in-memory ---------------------------- */

type MemoryBus struct {
	mu   sync.RWMutex
	subs map[chan []byte]struct{}
}

func NewMemory() *MemoryBus {
	return &MemoryBus{subs: map[chan []byte]struct{}{}}
}

func (b *MemoryBus) Publish(msg []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.subs {
		select {
		case ch <- msg:
		default: // drop slow consumers rather than blocking the producer
		}
	}
}

func (b *MemoryBus) Subscribe(ctx context.Context) <-chan []byte {
	ch := make(chan []byte, 64)
	b.mu.Lock()
	b.subs[ch] = struct{}{}
	b.mu.Unlock()
	go func() {
		<-ctx.Done()
		b.mu.Lock()
		delete(b.subs, ch)
		b.mu.Unlock()
		close(ch)
	}()
	return ch
}

func (b *MemoryBus) Close() {}

/* ----------------------------- redis ------------------------------ */

type RedisBus struct {
	client *redis.Client
	local  *MemoryBus
	cancel context.CancelFunc
	topic  string
}

func NewRedis(ctx context.Context, url string) (*RedisBus, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithCancel(context.Background())
	rb := &RedisBus{client: client, local: NewMemory(), cancel: cancel, topic: "honeypot:stream"}
	go func() {
		sub := client.Subscribe(cctx, rb.topic)
		defer sub.Close()
		for {
			msg, err := sub.ReceiveMessage(cctx)
			if err != nil {
				select {
				case <-cctx.Done():
					return
				case <-time.After(time.Second):
					continue
				}
			}
			rb.local.Publish([]byte(msg.Payload))
		}
	}()
	return rb, nil
}

func (b *RedisBus) Publish(msg []byte) {
	b.local.Publish(msg)
	_ = b.client.Publish(context.Background(), b.topic, msg).Err()
}

func (b *RedisBus) Subscribe(ctx context.Context) <-chan []byte { return b.local.Subscribe(ctx) }

func (b *RedisBus) Close() {
	b.cancel()
	_ = b.client.Close()
}
