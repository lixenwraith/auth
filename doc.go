// Package auth provides Argon2id password hashing and Argon2-SCRAM, a
// package-specific challenge/response, not SASL SCRAM-SHA-256, that can be
// bound to the TLS channel; a client trusts a login only once
// VerifyServerFinalMessage succeeds. Subpackages: limit and login for a server,
// token, signed and bearer for tokens. The README says what applications supply.
package auth
