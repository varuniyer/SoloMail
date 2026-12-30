package main

import (
	"context"
	"errors"
	"os"

	pbkdf2passwords "PBKDF2-passwords"
)

func readSecret(ctx context.Context, terminal *os.File, prompt string) (string, error) {
	secret, err := pbkdf2passwords.ReadSecret(ctx, terminal, prompt)
	if err == pbkdf2passwords.ErrNoTerminal {
		err = errors.New("Standard input must be a terminal, because solomail reads a secret there with the echo off.")
	}
	return secret, err
}
