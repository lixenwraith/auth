// Package auth provides Argon2id password hashing and Argon2-SCRAM, a
// package-specific challenge/response, not SASL SCRAM-SHA-256, that can be
// bound to the TLS channel; a client trusts a login only once
// VerifyServerFinalMessage succeeds. Subpackages hold tokens: token, signed,
// bearer. Applications supply TLS, limits and authorization: see the README.
package auth
