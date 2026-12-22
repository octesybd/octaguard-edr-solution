package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

type SignedCommand struct {
	CommandID string                 `json:"commandId"`
	Action    string                 `json:"action"`
	Endpoint  string                 `json:"endpointId"`
	Params    map[string]interface{} `json:"params"`
	Timestamp string                 `json:"timestamp"`
	Nonce     string                 `json:"nonce"`
	Signature string                 `json:"signature"`
}

// Verifier enforces HMAC-SHA256 integrity, clock-skew bounds, and nonce replay protection.
type Verifier struct {
	secret     []byte
	maxSkew    time.Duration
	mu         sync.Mutex
	seenNonces map[string]time.Time
}

func NewVerifier(secret string, maxSkew time.Duration) *Verifier {
	return &Verifier{
		secret:     []byte(secret),
		maxSkew:    maxSkew,
		seenNonces: make(map[string]time.Time),
	}
}

func (v *Verifier) Verify(cmd SignedCommand) error {
	if len(v.secret) == 0 {
		return errors.New("hmac secret not configured")
	}
	ts, err := time.Parse(time.RFC3339, cmd.Timestamp)
	if err != nil {
		return errors.New("invalid command timestamp")
	}
	if time.Since(ts).Abs() > v.maxSkew {
		return errors.New("command timestamp outside replay window")
	}

	canonical, err := json.Marshal(struct {
		CommandID string                 `json:"commandId"`
		Action    string                 `json:"action"`
		Endpoint  string                 `json:"endpointId"`
		Params    map[string]interface{} `json:"params"`
		Timestamp string                 `json:"timestamp"`
		Nonce     string                 `json:"nonce"`
	}{
		CommandID: cmd.CommandID,
		Action:    cmd.Action,
		Endpoint:  cmd.Endpoint,
		Params:    cmd.Params,
		Timestamp: cmd.Timestamp,
		Nonce:     cmd.Nonce,
	})
	if err != nil {
		return err
	}

	mac := hmac.New(sha256.New, v.secret)
	mac.Write(canonical)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(cmd.Signature)) {
		return errors.New("invalid HMAC-SHA256 signature")
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	now := time.Now()
	for k, exp := range v.seenNonces {
		if now.After(exp) {
			delete(v.seenNonces, k)
		}
	}
	if _, replay := v.seenNonces[cmd.Nonce]; replay {
		return errors.New("replay detected: nonce already consumed")
	}
	v.seenNonces[cmd.Nonce] = now.Add(v.maxSkew * 2)
	return nil
}
