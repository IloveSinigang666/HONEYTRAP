// Package producer emits live telemetry: it opens new sessions, streams their
// events into PostgreSQL and broadcasts each step on the bus.
package producer

import (
	"context"
	"encoding/json"
	"log"
	"math/rand"
	"sync"
	"time"

	"honeypot/internal/engine"
	"honeypot/internal/model"
	"honeypot/internal/store"
)

type pending struct {
	session    *model.Session
	raw        []engine.RawEvent
	start      time.Time
	eventCount int64
}

type Producer struct {
	store   *store.Store
	bus     bus
	factory *engine.Factory
	rng     *engine.Rng
	book    *engine.IpBook

	mu      sync.Mutex
	pending map[string]*pending
	stop    chan struct{}
}

// bus is the subset of bus.Bus the producer needs.
type bus interface {
	Publish(msg []byte)
}

func New(st *store.Store, b bus, factory *engine.Factory, seed uint32) *Producer {
	return &Producer{
		store:   st,
		bus:     b,
		factory: factory,
		rng:     engine.NewRng(seed ^ 0x9E3779B9),
		book:    engine.NewIpBook(),
		pending: map[string]*pending{},
		stop:    make(chan struct{}),
	}
}

func (p *Producer) Run(ctx context.Context) {
	go func() {
		for {
			settings, err := p.store.Settings(ctx)
			interval := int64(1500)
			if err == nil {
				if !settings.LiveStreamEnabled {
					interval = 2000 // idle heartbeat pacing when disabled
				} else {
					interval = engine.Jitter(settings.StreamMinIntervalMs, settings.StreamMaxIntervalMs)
				}
			} else {
				interval = engine.Jitter(900, 3200)
			}
			select {
			case <-ctx.Done():
				return
			case <-p.stop:
				return
			case <-time.After(time.Duration(interval) * time.Millisecond):
				p.tick(ctx)
			}
		}
	}()
	log.Printf("[producer] live telemetry scheduler started")
}

type tickResult struct {
	kind    string // event | session-new | session-close
	event   *model.SecurityEvent
	session *model.Session
}

func (p *Producer) tick(ctx context.Context) {
	result, err := p.step(ctx)
	if err != nil {
		log.Printf("[producer] tick error: %v", err)
		return
	}
	if result == nil {
		return
	}
	msg := model.StreamMessage{Kind: result.kind, At: isoNow(), Session: result.session, Event: result.event}
	payload, _ := json.Marshal(msg)
	p.bus.Publish(payload)

	// A new session emits both a session-new and its first event, like the mock.
	if result.kind == "session-new" && result.event != nil {
		evMsg := model.StreamMessage{Kind: "event", At: isoNow(), Event: result.event, Session: result.session}
		evPayload, _ := json.Marshal(evMsg)
		p.bus.Publish(evPayload)
	}
}

func isoNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00") }

func (p *Producer) step(ctx context.Context) (*tickResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()

	// Close exhausted sessions (oldest first, one per tick)
	var exhaustedID string
	var exhausted *pending
	for id, pd := range p.pending {
		if len(pd.raw) == 0 && (exhausted == nil || pd.start.Before(exhausted.start)) {
			exhaustedID, exhausted = id, pd
		}
	}
	if exhausted != nil {
		delete(p.pending, exhaustedID)
		if err := p.store.CloseSession(ctx, exhaustedID); err != nil {
			return nil, err
		}
		ended := isoNow()
		exhausted.session.Status = "closed"
		exhausted.session.EndedAt = &ended
		return &tickResult{kind: "session-close", session: exhausted.session}, nil
	}

	// Cap concurrent live sessions: force-close the oldest beyond the limit
	const maxLive = 10
	if len(p.pending) >= maxLive {
		oldestID := ""
		var oldest *pending
		for id, pd := range p.pending {
			if oldest == nil || pd.start.Before(oldest.start) {
				oldestID, oldest = id, pd
			}
		}
		if oldest != nil {
			delete(p.pending, oldestID)
			if err := p.store.CloseSession(ctx, oldestID); err != nil {
				return nil, err
			}
			ended := isoNow()
			oldest.session.Status = "closed"
			oldest.session.EndedAt = &ended
			return &tickResult{kind: "session-close", session: oldest.session}, nil
		}
	}

	liveWeighted := func() engine.Actor {
		adjusted := make([]engine.Actor, len(engine.Actors))
		for i, a := range engine.Actors {
			switch a.Key {
			case "ssh-postauth":
				a = a.WithWeight(2)
			case "research-scanner":
				a = a.WithWeight(4)
			}
			adjusted[i] = a
		}
		return p.rng.Weighted(adjusted)
	}

	if len(p.pending) == 0 || p.rng.Chance(0.3) {
		return p.openSession(ctx, liveWeighted(), now)
	}

	// Emit next event from a random pending session
	ids := make([]string, 0, len(p.pending))
	for id := range p.pending {
		ids = append(ids, id)
	}
	id := p.rng.Pick(ids)
	pd := p.pending[id]
	raw := pd.raw[0]
	pd.raw = pd.raw[1:]
	pd.eventCount++

	event := model.SecurityEvent{
		ID:           p.store.NextEventID(),
		SessionID:    pd.session.ID,
		SensorID:     pd.session.SensorID,
		Protocol:     pd.session.Protocol,
		Timestamp:    isoNow(),
		SourceIP:     pd.session.SourceIP,
		Type:         raw.Type,
		Summary:      raw.Summary,
		Severity:     raw.Severity,
		Detail:       model.SanitizedDetail{Fields: raw.Fields, RedactedCount: raw.Redacted},
		TechniqueIDs: raw.Techniques,
	}
	if err := p.store.InsertEvent(ctx, event); err != nil {
		return nil, err
	}
	duration := now.Sub(pd.start).Milliseconds()
	if err := p.store.TouchSession(ctx, pd.session.ID, pd.eventCount, duration); err != nil {
		return nil, err
	}
	pd.session.EventCount = pd.eventCount
	pd.session.DurationMs = duration
	return &tickResult{kind: "event", event: &event, session: pd.session}, nil
}

func (p *Producer) openSession(ctx context.Context, actor engine.Actor, now time.Time) (*tickResult, error) {
	// Disable throttling jitter variety: pick among enabled sensors via factory
	built := p.factory.NewSession(p.rng, actor, now)
	built.Session.Status = "active"
	built.Session.EndedAt = nil
	built.Session.DurationMs = 0

	if err := p.store.InsertLiveSession(ctx, *built.Session); err != nil {
		return nil, err
	}

	geo, _ := p.book.GeoFor(built.Session.SourceIP)
	srcRow := &engine.SourceRow{
		IP: built.Session.SourceIP, Geo: geo,
		Listings: []string{}, Protocols: []model.Protocol{built.Session.Protocol},
		TopClassification: built.Session.Classification,
	}
	if err := p.store.UpsertSource(ctx, srcRow, built.Session.Severity, built.Session.Classification); err != nil {
		return nil, err
	}

	var first *model.SecurityEvent
	if len(built.Raw) > 0 {
		raw := built.Raw[0]
		built.Raw = built.Raw[1:]
		first = &model.SecurityEvent{
			ID:           p.store.NextEventID(),
			SessionID:    built.Session.ID,
			SensorID:     built.Session.SensorID,
			Protocol:     built.Session.Protocol,
			Timestamp:    isoNow(),
			SourceIP:     built.Session.SourceIP,
			Type:         raw.Type,
			Summary:      raw.Summary,
			Severity:     raw.Severity,
			Detail:       model.SanitizedDetail{Fields: raw.Fields, RedactedCount: raw.Redacted},
			TechniqueIDs: raw.Techniques,
		}
		if err := p.store.InsertEvent(ctx, *first); err != nil {
			return nil, err
		}
		built.Session.EventCount = 1
	}

	p.pending[built.Session.ID] = &pending{
		session: built.Session, raw: built.Raw, start: now, eventCount: built.Session.EventCount,
	}
	return &tickResult{kind: "session-new", event: first, session: built.Session}, nil
}

var _ = rand.Intn // keep math/rand import if jitter switches implementation
