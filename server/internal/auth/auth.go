// Package auth provides session tokens (HMAC-signed), bcrypt password
// verification, and the user store for dashboard authentication.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrExpired            = errors.New("session expired")
	ErrBadToken           = errors.New("malformed token")
)

type User struct {
	Username string
	Role     string // analyst | admin
}

type Service struct {
	pool  *pgxpool.Pool
	secret []byte
	ttl   time.Duration
}

func NewService(pool *pgxpool.Pool, secret string) *Service {
	if secret == "" {
		secret = "dev-insecure-secret"
	}
	return &Service{pool: pool, secret: []byte(secret), ttl: 12 * time.Hour}
}

/** Passwords */

func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

/** Users */

const usersSchema = `
CREATE TABLE IF NOT EXISTS users (
  username text PRIMARY KEY,
  password_hash text NOT NULL,
  role text NOT NULL DEFAULT 'analyst',
  created_at timestamptz NOT NULL DEFAULT now()
);`

func (s *Service) EnsureSchema(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, usersSchema)
	return err
}

// EnsureDefaultUser upserts the bootstrap account (idempotent per username).
func (s *Service) EnsureDefaultUser(ctx context.Context, username, password string) error {
	var existing string
	err := s.pool.QueryRow(ctx, "SELECT password_hash FROM users WHERE username = $1", username).Scan(&existing)
	if err == nil {
		return nil // already provisioned — never reset an existing password
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO users (username, password_hash, role) VALUES ($1,$2,'admin') ON CONFLICT (username) DO NOTHING`,
		username, hash)
	if err == nil {
		fmt.Printf("[auth] bootstrap user %q created\n", username)
	}
	return err
}

func (s *Service) Authenticate(ctx context.Context, username, password string) (User, error) {
	var hash, role string
	err := s.pool.QueryRow(ctx,
		"SELECT password_hash, role FROM users WHERE username = $1", username).Scan(&hash, &role)
	if err != nil {
		return User{}, ErrInvalidCredentials
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return User{}, ErrInvalidCredentials
	}
	return User{Username: username, Role: role}, nil
}

/** Tokens — compact HMAC-SHA256 signed JSON, base64url segments. */

type claims struct {
	Sub   string `json:"sub"`
	Role  string `json:"role"`
	Exp   int64  `json:"exp"`
}

var b64 = base64.RawURLEncoding

func (s *Service) Issue(user User) (string, time.Time, error) {
	exp := time.Now().Add(s.ttl)
	c, _ := json.Marshal(claims{Sub: user.Username, Role: user.Role, Exp: exp.Unix()})
	payload := b64.EncodeToString(c)
	sig := s.sign(payload)
	return payload + "." + sig, exp, nil
}

func (s *Service) sign(payload string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return b64.EncodeToString(mac.Sum(nil))
}

func (s *Service) Verify(token string) (User, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return User{}, ErrBadToken
	}
	if !hmac.Equal([]byte(s.sign(parts[0])), []byte(parts[1])) {
		return User{}, ErrBadToken
	}
	var c claims
	raw, err := b64.DecodeString(parts[0])
	if err != nil {
		return User{}, ErrBadToken
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return User{}, ErrBadToken
	}
	if time.Now().Unix() > c.Exp {
		return User{}, ErrExpired
	}
	return User{Username: c.Sub, Role: c.Role}, nil
}

/** Rate limiter — fixed-window per-key counter for login/ingest protection. */

type RateLimiter struct {
	mu      sync.Mutex
	counts  map[string]*window
	limit   int
	per     time.Duration
}

type window struct {
	count int
	start time.Time
}

func NewRateLimiter(limit int, per time.Duration) *RateLimiter {
	return &RateLimiter{counts: map[string]*window{}, limit: limit, per: per}
}

// Allow records a hit for key and reports whether it is within the limit.
func (r *RateLimiter) Allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	w, ok := r.counts[key]
	if !ok || now.Sub(w.start) > r.per {
		r.counts[key] = &window{count: 1, start: now}
		return true
	}
	w.count++
	if len(r.counts) > 4096 { // bound memory
		for k, win := range r.counts {
			if now.Sub(win.start) > r.per {
				delete(r.counts, k)
			}
		}
	}
	return w.count <= r.limit
}
