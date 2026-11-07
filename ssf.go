package main

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	transmitter  = "https://ssf.caep.dev"
	deliveryPoll = "urn:ietf:rfc:8936"
)

var caepEvents = []string{
	"https://schemas.openid.net/secevent/caep/event-type/session-revoked",
	"https://schemas.openid.net/secevent/caep/event-type/credential-change",
	"https://schemas.openid.net/secevent/caep/event-type/device-compliance-change",
	"https://schemas.openid.net/secevent/caep/event-type/token-claims-change",
	"https://schemas.openid.net/secevent/caep/event-type/assurance-level-change",
}

// Config is the transmitter metadata from .well-known/ssf-configuration.
type Config struct {
	Issuer                string   `json:"issuer"`
	DeliveryMethods       []string `json:"delivery_methods_supported"`
	ConfigurationEndpoint string   `json:"configuration_endpoint"`
	StatusEndpoint        string   `json:"status_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	VerificationEndpoint  string   `json:"verification_endpoint"`
	SpecVersion           string   `json:"spec_version"`
}

type Stream struct {
	StreamID string `json:"stream_id"`
}

// APIError is returned for non-2xx responses from the transmitter.
type APIError struct {
	Status int
	Body   string
	Method string
	URL    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s %s -> %d: %s", e.Method, e.URL, e.Status, e.Body)
}

// Receiver is a minimal SSF receiver client for the caep.dev transmitter.
type Receiver struct {
	token  string
	client *http.Client
	Config Config

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey // kid -> key
}

func NewReceiver(token string) *Receiver {
	return &Receiver{
		token:  token,
		client: &http.Client{Timeout: 30 * time.Second},
		keys:   map[string]*rsa.PublicKey{},
	}
}

func (r *Receiver) do(method, u string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return &APIError{Status: res.StatusCode, Body: string(data), Method: method, URL: u}
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Discover fetches the transmitter metadata and its JWKS.
func (r *Receiver) Discover() error {
	res, err := r.client.Get(transmitter + "/.well-known/ssf-configuration")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("discovery failed: %d", res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(&r.Config); err != nil {
		return err
	}
	return r.refreshKeys()
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (r *Receiver) refreshKeys() error {
	res, err := r.client.Get(r.Config.JWKSURI)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	r.mu.Lock()
	r.keys = keys
	r.mu.Unlock()
	return nil
}

func (r *Receiver) key(kid string) (*rsa.PublicKey, error) {
	r.mu.Lock()
	k, ok := r.keys[kid]
	r.mu.Unlock()
	if ok {
		return k, nil
	}
	// Key rotation: refetch once on an unknown kid.
	if err := r.refreshKeys(); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if k, ok = r.keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown kid %q", kid)
}

func (r *Receiver) ListStreams() ([]Stream, error) {
	var raw json.RawMessage
	if err := r.do(http.MethodGet, r.Config.ConfigurationEndpoint, nil, &raw); err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '[' {
		var list []Stream
		return list, json.Unmarshal(raw, &list)
	}
	var one Stream
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, err
	}
	return []Stream{one}, nil
}

func (r *Receiver) CreatePollStream(description string) (map[string]any, error) {
	in := map[string]any{
		"delivery":         map[string]string{"method": deliveryPoll},
		"events_requested": caepEvents,
		"description":      description,
	}
	var out map[string]any
	err := r.do(http.MethodPost, r.Config.ConfigurationEndpoint, in, &out)
	return out, err
}

func (r *Receiver) DeleteStream(id string) error {
	return r.do(http.MethodDelete, r.Config.ConfigurationEndpoint+"?stream_id="+url.QueryEscape(id), nil, nil)
}

// Verify requests a Verification Event; it is delivered via poll.
func (r *Receiver) Verify(streamID, state string) error {
	in := map[string]string{"stream_id": streamID}
	if state != "" {
		in["state"] = state
	}
	return r.do(http.MethodPost, r.Config.VerificationEndpoint, in, nil)
}

type pollResponse struct {
	Sets          map[string]string `json:"sets"`
	MoreAvailable bool              `json:"moreAvailable"`
}

// Poll implements RFC 8936 polling.
func (r *Receiver) Poll(ack []string, maxEvents int) (pollResponse, error) {
	if ack == nil {
		ack = []string{}
	}
	in := map[string]any{"ack": ack, "maxEvents": maxEvents, "returnImmediately": true}
	var out pollResponse
	err := r.do(http.MethodPost, transmitter+"/ssf/streams/poll", in, &out)
	return out, err
}

// VerifySET checks the RS256 signature and issuer of a SET and returns its claims.
// On failure the (unverified) claims are still returned when decodable.
func (r *Receiver) VerifySET(jwt string) (claims map[string]any, err error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}
	payload, derr := base64.RawURLEncoding.DecodeString(parts[1])
	if derr != nil {
		return nil, fmt.Errorf("bad payload: %w", derr)
	}
	if derr = json.Unmarshal(payload, &claims); derr != nil {
		return nil, fmt.Errorf("bad payload: %w", derr)
	}

	hb, derr := base64.RawURLEncoding.DecodeString(parts[0])
	if derr != nil {
		return claims, fmt.Errorf("bad header: %w", derr)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if derr = json.Unmarshal(hb, &hdr); derr != nil {
		return claims, fmt.Errorf("bad header: %w", derr)
	}
	if hdr.Alg != "RS256" {
		return claims, fmt.Errorf("unsupported alg %q", hdr.Alg)
	}
	key, derr := r.key(hdr.Kid)
	if derr != nil {
		return claims, derr
	}
	sig, derr := base64.RawURLEncoding.DecodeString(parts[2])
	if derr != nil {
		return claims, fmt.Errorf("bad signature: %w", derr)
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if derr = rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); derr != nil {
		return claims, fmt.Errorf("signature invalid: %w", derr)
	}
	if iss, _ := claims["iss"].(string); iss != r.Config.Issuer {
		return claims, fmt.Errorf("unexpected issuer %q", iss)
	}
	return claims, nil
}
