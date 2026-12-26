// PassGate Kit - Go (net/http) lightweight, zero-dependency REST verification and signed session-token microservice.
// Made by Farbod Yekta.
//
// Run:  go run .            (listens on :8080, override with PORT)
// Env:  PASSGATE_TOKEN_SECRET, PASSGATE_RATE_LIMIT (default 10), PASSGATE_RATE_WINDOW seconds (default 60)
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type credential struct {
	Algorithm  string `json:"algorithm"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iterations int    `json:"iterations"`
}

type roleCredential struct {
	Role       string     `json:"role"`
	Credential credential `json:"credential"`
}

type verifyRequest struct {
	Secret     string           `json:"secret"`
	Credential *credential      `json:"credential"`
	Roles      []roleCredential `json:"roles"`
	IssueToken bool             `json:"issue_token"`
	TTLSeconds int              `json:"ttl_seconds"`
}

var (
	tokenSecret = []byte(envOr("PASSGATE_TOKEN_SECRET", "change-me-in-production"))
	rateLimit   = envInt("PASSGATE_RATE_LIMIT", 10)
	rateWindow  = time.Duration(envInt("PASSGATE_RATE_WINDOW", 60)) * time.Second
	mu          sync.Mutex
	hits        = map[string][]time.Time{}
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return d
}

// pbkdf2SHA256 implements PBKDF2-HMAC-SHA-256 (RFC 8018) with the standard library only.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func checkCredential(secret string, c credential) bool {
	salt, err := hex.DecodeString(c.Salt)
	if err != nil {
		return false
	}
	var actual string
	if c.Algorithm == "sha256" {
		sum := sha256.Sum256(append(salt, []byte(secret)...))
		actual = hex.EncodeToString(sum[:])
	} else {
		iter := c.Iterations
		if iter <= 0 {
			iter = 150000
		}
		actual = hex.EncodeToString(pbkdf2SHA256([]byte(secret), salt, iter, 32))
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(strings.ToLower(c.Hash))) == 1
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signToken(claims map[string]any, ttl int) string {
	now := time.Now().Unix()
	claims["iat"] = now
	claims["exp"] = now + int64(ttl)
	header, _ := json.Marshal(map[string]string{"alg": "HS256", "typ": "PGK"})
	body, _ := json.Marshal(claims)
	input := b64u(header) + "." + b64u(body)
	mac := hmac.New(sha256.New, tokenSecret)
	mac.Write([]byte(input))
	return input + "." + b64u(mac.Sum(nil))
}

func readToken(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed")
	}
	mac := hmac.New(sha256.New, tokenSecret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal([]byte(b64u(mac.Sum(nil))), []byte(parts[2])) {
		return nil, errors.New("bad-signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed")
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, errors.New("malformed")
	}
	exp, _ := claims["exp"].(float64)
	if int64(exp) < time.Now().Unix() {
		return nil, errors.New("expired")
	}
	return claims, nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func limited(w http.ResponseWriter, r *http.Request) bool {
	ip := clientIP(r)
	now := time.Now()
	mu.Lock()
	defer mu.Unlock()
	recent := hits[ip][:0]
	for _, t := range hits[ip] {
		if now.Sub(t) <= rateWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= rateLimit {
		hits[ip] = recent
		w.Header().Set("Retry-After", strconv.Itoa(int(rateWindow.Seconds())))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "detail": "Too many attempts"})
		return true
	}
	hits[ip] = append(recent, now)
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "passgate-kit-go", "version": "1.0.0"})
}

func hashHandler(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Secret     string `json:"secret"`
		Iterations int    `json:"iterations"`
		Algorithm  string `json:"algorithm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "detail": "invalid JSON"})
		return
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	saltHex := hex.EncodeToString(salt)
	if body.Algorithm == "sha256" {
		sum := sha256.Sum256(append(salt, []byte(body.Secret)...))
		writeJSON(w, http.StatusOK, credential{Algorithm: "sha256", Salt: saltHex, Hash: hex.EncodeToString(sum[:])})
		return
	}
	if body.Iterations <= 0 {
		body.Iterations = 150000
	}
	writeJSON(w, http.StatusOK, map[string]any{"algorithm": "pbkdf2", "salt": saltHex, "iterations": body.Iterations,
		"hash": hex.EncodeToString(pbkdf2SHA256([]byte(body.Secret), salt, body.Iterations, 32))})
}

func verifyHandler(w http.ResponseWriter, r *http.Request) {
	if limited(w, r) {
		return
	}
	var body verifyRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "detail": "invalid JSON"})
		return
	}
	ok, role := false, ""
	switch {
	case len(body.Roles) > 0:
		for _, rc := range body.Roles {
			if checkCredential(body.Secret, rc.Credential) {
				ok, role = true, rc.Role
				break
			}
		}
	case body.Credential != nil:
		ok = checkCredential(body.Secret, *body.Credential)
	default:
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "detail": "Provide credential or roles"})
		return
	}
	out := map[string]any{"ok": ok}
	if role != "" {
		out["role"] = role
	}
	if ok && body.IssueToken {
		ttl := body.TTLSeconds
		if ttl <= 0 {
			ttl = 1800
		}
		claims := map[string]any{"role": "member"}
		if role != "" {
			claims["role"] = role
		}
		out["token"] = signToken(claims, ttl)
		out["expires_in"] = ttl
	}
	writeJSON(w, http.StatusOK, out)
}

func tokenHandler(w http.ResponseWriter, r *http.Request) {
	if limited(w, r) {
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "detail": "invalid JSON"})
		return
	}
	claims, err := readToken(body.Token)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "reason": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "claims": claims})
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", health)
	mux.HandleFunc("/api/hash", hashHandler)
	mux.HandleFunc("/api/verify", verifyHandler)
	mux.HandleFunc("/api/token", tokenHandler)
	port := envOr("PORT", "8080")
	log.Printf("PassGate Kit Go verification service on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, cors(mux)))
}
