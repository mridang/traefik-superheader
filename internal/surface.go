package internal

// Mode is a string-valued option.
type Mode string

const (
	ModeOn  Mode = "on"
	ModeOff Mode = "off"
)

// Reader reads a value.
type Reader interface {
	Read() string
}

// Base is a named type.
type Base struct {
	Name string
}

// Label returns the label of b.
func (b Base) Label() string {
	return ""
}

// Widget is a sized thing.
type Widget struct {
	Size int
}

// Count reports how many names were given.
func Count(name string, n int) string {
	return ""
}

// Lookup finds key.
func Lookup(key string) (string, bool) {
	return "", false
}

// Describe names the widget.
func (w Widget) Describe() string {
	return ""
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
