package core

import "context"

// Test seam of the erasure job (88-4): a hook called before each step, which
// can fail it to simulate a crash.
func SetErasureStepHook(fn func(req *Record, step string) error) { erasureStepHook = fn }

// ForgetErasureSecret drops the in-memory copy of the secret.
func ForgetErasureSecret(app App) { app.Store().Remove(erasureSecretStoreKey) }

// ErasureTokensReadable reports whether the provider tokens of a request can be read.
func ErasureTokensReadable(app App, req *Record) bool {
	tokens, err := openErasureTokens(app, context.Background(), req)

	return err == nil && len(tokens) > 0
}
