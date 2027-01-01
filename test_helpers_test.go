package main

import (
	"testing"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func check(t *testing.T, ok bool, format string, args ...any) {
	t.Helper()
	if !ok {
		t.Fatalf(format, args...)
	}
}

func equal[T comparable](t *testing.T, got, want T, label string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
}

func mustStore(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := LoadStore(dir)
	must(t, err)
	return s
}

func mustLogger(t *testing.T, dir string) *Logger {
	t.Helper()
	l, err := NewLogger(dir)
	must(t, err)
	return l
}
