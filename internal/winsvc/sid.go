// Package winsvc runs the gateway as a Windows service under its own
// low-privilege account, and protects the data folder.
package winsvc

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	serviceName = "PasskeyGateway"
	account     = `NT SERVICE\` + serviceName
)

// serviceSID computes the SID Windows derives from a service's name. Knowing it
// in advance lets setup grant access before the service exists.
func serviceSID(name string) string {
	h := sha1.New() // fixed by Windows, not used for security here
	binary.Write(h, binary.LittleEndian, utf16.Encode([]rune(strings.ToUpper(name))))
	sum := h.Sum(nil)
	sid := "S-1-5-80"
	for i := 0; i < len(sum); i += 4 {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return sid
}
