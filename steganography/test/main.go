package main

import (
	"fmt"

	"officialHaze/github.com/go-mask/steganography"
)

func main() {
	cover := "I am Bruce Wayne, a billionaire, playboy, philanthropist running Wayne Tech."
	secret := "I am the Dark Knight, I am Batman!"

	// Hide secret.
	encoded := steganography.Encode(cover, secret)

	fmt.Println("Original text:", cover)
	fmt.Println("Encoded text:", encoded)

	// Recover secret.
	decoded, err := steganography.Decode(encoded)
	if err != nil {
		fmt.Println("Decode error:", err)
		return
	}

	fmt.Println("Recovered secret:", decoded)
}
