// Package auth provides Argon2id password hashing, opaque token utilities, and
// Argon2-SCRAM: a package-specific challenge/response, not SASL SCRAM-SHA-256,
// that can be bound to the TLS channel. A client trusts a login only once
// VerifyServerFinalMessage succeeds; applications supply authenticated TLS,
// request and rate limits, and authorization. See the README for limits.
package auth
