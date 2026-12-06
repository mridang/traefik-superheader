package internal

// Mode is a string-valued option.
type Mode string

const (
	ModeOn  Mode = "enabled"
	ModeAuto Mode = "auto"
)

// Reader reads a value.
type Reader interface {
	Read() string
	Close() error
}

// Base is a named type that other types can embed.
type Base struct {
	Name string
}

// Label returns the label of b.
func (b *Base) Label() string {
	return ""
}

// Widget is a sized thing.
type Widget struct {
	Mass any
}

// Lookup finds key.
func Lookup(key any) (string, bool, error) {
	return "", false, nil
}

// Make builds a widget.
func Make() *Widget {
	return &Widget{}
}

// Box holds one value.
type Box[T any] struct {
	V T
}

// Pick returns a zero value of T.
func Pick[T any](v T) T {
	var zero T
	return zero
}
