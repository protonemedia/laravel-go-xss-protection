// Package tests builds the smoke test application for its tests.
package tests

import (
	"testing"

	"go.laravel.com/laraveltest"

	"app/bootstrap"
)

func New(t testing.TB, with ...laraveltest.Option) *laraveltest.Client {
	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{
			"APP_ENV":          "testing",
			"CACHE_STORE":      "memory",
			"QUEUE_CONNECTION": "sync",
			"SESSION_DRIVER":   "memory",
		}),
	}, with...)

	return laraveltest.New(t, bootstrap.Options(), with...)
}
