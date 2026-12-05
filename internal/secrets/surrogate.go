package secrets

import (
	"crypto/rand"
	"strings"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// minRandom is the least number of random characters a surrogate has.
const minRandom = 8

// randomAlnum returns n characters drawn uniformly from [A-Za-z0-9].
func randomAlnum(n int) string {
	var b strings.Builder
	b.Grow(n)
	buf := make([]byte, 64)
	for b.Len() < n {
		rand.Read(buf) // never fails (crypto/rand panics instead)
		for _, c := range buf {
			// 248 = 4*62: reject the tail so every character is equally likely.
			if c < 248 && b.Len() < n {
				b.WriteByte(alnum[int(c)%len(alnum)])
			}
		}
	}
	return b.String()
}

// NewSurrogate returns prefix followed by n random characters from [A-Za-z0-9].
func NewSurrogate(prefix string, n int) string {
	return prefix + randomAlnum(n)
}

// Surrogate returns a stand-in for real with the same length, keeping a
// recognisable prefix: everything up to and including the last '_' or '-'
// within the first 14 characters ("ghp_", "sk-ant-oat01-", "npm_"). The
// rest is random [A-Za-z0-9]. If that would leave fewer than 8 random
// characters the prefix is dropped. It never equals real. For a value
// shorter than 8 characters it returns "": too short to swap safely.
func Surrogate(real string) string {
	if len(real) < minRandom {
		return ""
	}
	head := real
	if len(head) > 14 {
		head = head[:14]
	}
	prefix := ""
	if i := strings.LastIndexAny(head, "_-"); i >= 0 {
		prefix = real[:i+1]
	}
	if len(real)-len(prefix) < minRandom {
		prefix = ""
	}
	for {
		s := prefix + randomAlnum(len(real)-len(prefix))
		if s != real {
			return s
		}
	}
}
