package core

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/doodlemania2/claviger/tools/auth"
	"github.com/doodlemania2/claviger/tools/hook"
	"github.com/doodlemania2/claviger/tools/types"
)

// Fork-local: the provider tokens an erasure revokes
// (docs/specs/erasure-provider-proof.md, "Apple tokens").
//
// A token comes from the sign-in that proved the request. It is kept on the
// request, sealed: AES-256-GCM under a random key that the KEK of tools/keys
// wraps, with the request id as authenticated data. Without a KEK it stays in
// memory only. It is gone when it was used, or when the request ends.

const (
	erasureTokenField    = "providerTokens"
	erasureTokenStoreKey = "__clvErasureTokens__"

	// tries before a revocation is given up, and the pause between two (it
	// doubles, from the first to the last): about three days in all
	erasureRevokeAttempts  = 10
	erasureRevokeFirstWait = 10 * time.Minute
	erasureRevokeMaxWait   = 24 * time.Hour

	// ErasureProviderRevoked and the others are the outcomes at a provider.
	ErasureProviderRevoked      = "revoked"
	ErasureProviderPending      = "pending"
	ErasureProviderFailed       = "failed"
	ErasureProviderNotAvailable = "not_available"
	ErasureProviderKept         = "kept"
)

// ErasureProviderToken is a token to revoke when the erasure runs.
type ErasureProviderToken struct {
	Provider string `json:"provider"`
	Token    string `json:"token"`
	Hint     string `json:"hint"`
}

// ErasureProviderResult says what happened to the connection at a provider.
type ErasureProviderResult struct {
	Provider string `json:"provider"`
	Status   string `json:"status"`
}

// erasureSealed is the stored form of the tokens of one request.
type erasureSealed struct {
	KekId    string    `json:"kekId,omitempty"`
	Wrapped  []byte    `json:"wrapped,omitempty"`
	Data     []byte    `json:"data,omitempty"`
	Memory   bool      `json:"memory,omitempty"` // no KEK: the tokens are in this process only
	Attempts int       `json:"attempts"`
	Next     time.Time `json:"next"`
}

// erasureTokenMemory holds the tokens of an app without a KEK, by request id.
type erasureTokenMemory struct {
	mu   sync.Mutex
	rows map[string][]ErasureProviderToken
}

func erasureMemoryTokens(app App) *erasureTokenMemory {
	return app.Store().GetOrSet(erasureTokenStoreKey, func() any {
		return &erasureTokenMemory{rows: map[string][]ErasureProviderToken{}}
	}).(*erasureTokenMemory)
}

func (m *erasureTokenMemory) set(id string, tokens []ErasureProviderToken) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(tokens) == 0 {
		delete(m.rows, id)
	} else {
		m.rows[id] = tokens
	}
}

func (m *erasureTokenMemory) get(id string) []ErasureProviderToken {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.rows[id]
}

func erasureTokenCipher(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

func erasureTokenAAD(requestId string) []byte {
	return []byte("claviger-erasure-tokens-v1\x00" + requestId)
}

// sealErasureTokens returns the tokens in their stored form, for the request
// with this id. When they cannot be sealed they stay in memory: a deletion does
// not wait for a key service. Call it outside a transaction.
func sealErasureTokens(app App, ctx context.Context, id string, tokens []ErasureProviderToken) string {
	if len(tokens) == 0 {
		return ""
	}

	s, err := sealErasureTokensWithKEK(app, ctx, id, tokens)
	if err != nil {
		app.Logger().Warn("The provider tokens of an erasure are kept in memory only", "request", id, "error", err.Error())
		erasureMemoryTokens(app).set(id, tokens)

		s = &erasureSealed{Memory: true}
	}

	raw, _ := json.Marshal(s)

	return string(raw)
}

func sealErasureTokensWithKEK(app App, ctx context.Context, id string, tokens []ErasureProviderToken) (*erasureSealed, error) {
	src, err := FieldKeySourceLoader(app)
	if err != nil {
		return nil, err
	}

	plain, err := json.Marshal(tokens)
	if err != nil {
		return nil, err
	}

	dek := make([]byte, 32)
	_, _ = rand.Read(dek)

	aead, err := erasureTokenCipher(dek)
	if err != nil {
		return nil, err
	}

	wrapped, err := src.Wrap(ctx, dek)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)

	return &erasureSealed{
		KekId: src.KeyID(), Wrapped: wrapped, Data: aead.Seal(nonce, nonce, plain, erasureTokenAAD(id)),
	}, nil
}

func erasureSealedOf(req *Record) *erasureSealed {
	raw := req.GetString(erasureTokenField)
	if raw == "" {
		return nil
	}

	s := &erasureSealed{}
	if json.Unmarshal([]byte(raw), s) != nil {
		return nil
	}

	return s
}

var (
	errErasureTokensUnreadable = errors.New("the stored provider tokens cannot be read")
	errErasureTokensLocked     = errors.New("the key of the stored provider tokens is not available")
)

// openErasureTokens returns the tokens of a request.
func openErasureTokens(app App, ctx context.Context, req *Record) ([]ErasureProviderToken, error) {
	s := erasureSealedOf(req)
	if s == nil {
		return nil, nil
	}

	if s.Memory {
		if tokens := erasureMemoryTokens(app).get(req.Id); len(tokens) > 0 {
			return tokens, nil
		}

		return nil, errErasureTokensUnreadable // the process restarted
	}

	src, err := FieldKeySourceLoader(app)
	if err != nil {
		return nil, errErasureTokensLocked
	}

	dek, err := src.Unwrap(ctx, s.KekId, s.Wrapped)
	if err != nil {
		return nil, errErasureTokensLocked
	}

	aead, err := erasureTokenCipher(dek)
	if err != nil || len(s.Data) < aead.NonceSize() {
		return nil, errErasureTokensUnreadable
	}

	n := aead.NonceSize()

	plain, err := aead.Open(nil, s.Data[:n], s.Data[n:], erasureTokenAAD(req.Id))
	if err != nil {
		return nil, errErasureTokensUnreadable
	}

	var tokens []ErasureProviderToken
	if json.Unmarshal(plain, &tokens) != nil {
		return nil, errErasureTokensUnreadable
	}

	return tokens, nil
}

// dropErasureTokens forgets the tokens of a request. The caller saves it.
func dropErasureTokens(app App, req *Record) {
	erasureMemoryTokens(app).set(req.Id, nil)
	req.Set(erasureTokenField, "")
}

// erasureRevoker is the provider as the collection has it set up, or nil when
// it cannot revoke anything.
func erasureRevoker(col *Collection, name string) auth.TokenRevoker {
	cfg, ok := col.OAuth2.GetProviderConfig(name)
	if !ok {
		return nil
	}

	p, err := cfg.InitProvider()
	if err != nil {
		return nil
	}

	r, _ := p.(auth.TokenRevoker)

	return r
}

// ErasureRevocable reports whether an erasure can disconnect the provider.
func ErasureRevocable(name string) bool {
	p, err := auth.NewProviderByName(name)
	if err != nil {
		return false
	}

	_, ok := p.(auth.TokenRevoker)

	return ok
}

// revokeErasureToken makes one try. It reports success and logs a failure
// without the token.
func revokeErasureToken(app App, ctx context.Context, col *Collection, requestId string, t ErasureProviderToken) bool {
	r := erasureRevoker(col, t.Provider)
	if r == nil {
		return false
	}

	if err := r.RevokeToken(ctx, t.Token, t.Hint); err != nil {
		app.Logger().Warn("Failed to revoke a provider token of an erasure",
			"request", requestId, "provider", t.Provider, "error", err.Error())

		return false
	}

	return true
}

// stepProviders ends the connection at the sign-in providers that expect it,
// before the links to them are erased. It never fails the job: what does not
// work now is tried again by RetryErasureRevocations.
func (rc *erasureRun) stepProviders() error {
	if !rc.subj.Collection().IsAuth() || erasureMetaIsReplay(rc.req) {
		return nil
	}

	links, err := rc.app.FindAllExternalAuthsByRecord(rc.subj)
	if err != nil {
		return err
	}

	held, err := rc.held(rc.subj.Collection(), []string{rc.subj.Id})
	if err != nil {
		return err
	}

	tokens, openErr := openErasureTokens(rc.app, rc.ctx, rc.req)

	var left []ErasureProviderToken

	res := rc.result()
	res.Providers = nil // the step can run again after a crash

	for _, l := range links {
		if !ErasureRevocable(l.Provider()) {
			continue
		}

		status, retry := rc.revokeLink(l.Provider(), held[rc.subj.Id], tokens, openErr)
		left = append(left, retry...)
		res.Providers = append(res.Providers, ErasureProviderResult{Provider: l.Provider(), Status: status})
	}

	if len(left) == 0 {
		dropErasureTokens(rc.app, rc.req)

		return nil
	}

	scheduleErasureRevocation(rc.req, 1)

	return nil
}

func (rc *erasureRun) revokeLink(provider string, held bool, tokens []ErasureProviderToken, openErr error) (string, []ErasureProviderToken) {
	if held {
		return ErasureProviderKept, nil // the account stays, and so does its sign-in
	}

	if errors.Is(openErr, errErasureTokensLocked) {
		return ErasureProviderPending, []ErasureProviderToken{{Provider: provider}}
	}

	if openErr != nil {
		return ErasureProviderFailed, nil
	}

	for _, t := range tokens {
		if t.Provider != provider {
			continue
		}

		if revokeErasureToken(rc.app, rc.ctx, rc.subj.Collection(), rc.req.Id, t) {
			return ErasureProviderRevoked, nil
		}

		return ErasureProviderPending, []ErasureProviderToken{t}
	}

	return ErasureProviderNotAvailable, nil
}

// expireErasureRequest ends a request nobody confirmed. The caller saves it.
func expireErasureRequest(app App, r *Record) {
	r.Set("state", DataRequestStateExpired)
	r.Set("tokenHash", "")
	r.Set("cancelledAt", types.NowDateTime())
	dropErasureTokens(app, r)
}

// hideErasureFields keeps the status hash and the sealed tokens out of the
// records API, which shows hidden fields to superusers.
func (app *BaseApp) hideErasureFields() {
	app.OnRecordEnrich(CollectionNameDataRequests).Bind(&hook.Handler[*RecordEnrichEvent]{
		Id:       "__clvErasureHide__",
		Priority: 100,
		Func: func(e *RecordEnrichEvent) error {
			e.Record.Hide("statusHash", erasureTokenField)

			err := e.Next()

			e.Record.Hide("statusHash", erasureTokenField)

			return err
		},
	})
}
