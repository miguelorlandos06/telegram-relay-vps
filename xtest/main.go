// Test de compatibilidad Go↔Java: abre el sobre sellado por Java,
// sella uno para Java y decodifica el pet SYN de Java.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"relay-native/relay"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("uso: xtest <secret_hex>")
		fmt.Println("  (opcional: /tmp/java_sealed.bin y /tmp/java_pet.bin producidos por la APK)")
		os.Exit(1)
	}
	secret, _ := hex.DecodeString(os.Args[1])
	key := "pet_user_123456_id_" + strings.Repeat("ab", 32) + ".bin"

	// 1) abrir el sobre de Java
	jb, err := os.ReadFile("/tmp/java_sealed.bin")
	if err == nil {
		plain := relay.Open(secret, relay.DeriveAESKey(secret), key, jb)
		fmt.Printf("open(java_sealed) = %q\n", string(plain))
	} else {
		fmt.Println("(falta java_sealed.bin)")
	}

	// 2) sellar para Java
	env := relay.Seal(secret, relay.DeriveAESKey(secret), key, []byte("hola-desde-go"))
	os.WriteFile("/tmp/go_sealed.bin", env, 0644)

	// 3) decodificar el pet de Java
	if pb, err := os.ReadFile("/tmp/java_pet.bin"); err == nil {
		pet, err := relay.DecodePet(pb)
		if err != nil {
			fmt.Println("DecodePet(java_pet) ERROR:", err)
		} else {
			fmt.Printf("DecodePet(java_pet): flags=%02x seq=%d conn=%d host=%s port=%d data=%dB\n",
				pet.Flags, pet.Seq, pet.Conn, pet.Host, pet.Port, len(pet.Data))
		}
	}
	fmt.Println("TEST_GO_OK")
}
