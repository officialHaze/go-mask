package steganography

import (
	"encoding/binary"
	"errors"
	"strings"
)

// Defined errors
var (
	ErrPayloadHeaderLength = errors.New("invalid encoded header length")
	ErrCorruptedPayload    = errors.New("incomplete or corrupted payload")
)

const (
	zero = '\u200B' // Zero Width Space
	one  = '\u200C' // Zero Width Non-Joiner
)

// Encode hides a message inside cover text.
func Encode(cover, secret string) string {
	// Convert secret into UTF-8 bytes.
	payload := []byte(secret)

	// Add payload length (4 bytes) before the message.
	data := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(data[:4], uint32(len(payload)))
	copy(data[4:], payload)

	var hidden strings.Builder

	// Convert every byte into 8 invisible bits.
	for _, b := range data {
		for i := 7; i >= 0; i-- {
			if (b>>i)&1 == 0 {
				hidden.WriteRune(zero)
			} else {
				hidden.WriteRune(one)
			}
		}
	}

	// Append invisible data to cover text.
	return cover + hidden.String()
}

// Decode extracts the hidden message.
func Decode(encoded string) (string, error) {
	var bits []byte

	for _, r := range encoded {
		switch r {
		case zero:
			bits = append(bits, 0)
		case one:
			bits = append(bits, 1)
		}
	}

	// Need at least 4 bytes (32 bits) for the header length.
	if len(bits) < 32 {
		return "", ErrPayloadHeaderLength
	}

	// Convert bits back into bytes.
	var data []byte

	for i := 0; i+8 <= len(bits); i += 8 {
		var b byte

		for j := 0; j < 8; j++ {
			b = (b << 1) | bits[i+j]
		}

		data = append(data, b)
	}

	// Read payload length.
	length := binary.BigEndian.Uint32(data[:4])

	if uint64(length) > uint64(len(data)-4) {
		return "", ErrCorruptedPayload
	}

	return string(data[4 : 4+length]), nil
}
