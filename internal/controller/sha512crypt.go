// 이 파일: MOK 콘솔 등록 비밀번호의 SHA-512 crypt 해시를 계산합니다.
package controller

import (
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"strings"
)

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// mokPasswordHash 는 mokutil --hash-file 이 읽는 SHA-512 crypt 문자열을 만듭니다.
// 원문은 명령 인자·로그·에이전트로 보내지 않습니다. 시험에서 실패를 주입할 수 있게 변수로 둡니다.
var mokPasswordHash = func(password string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("MOK 비밀번호 해시 salt 생성 실패: %w", err)
	}
	salt := make([]byte, len(raw))
	for i, b := range raw {
		salt[i] = cryptAlphabet[int(b)%len(cryptAlphabet)]
	}
	return sha512Crypt(password, string(salt)), nil
}

// sha512Crypt 는 Ulrich Drepper 의 SHA-crypt 명세(glibc crypt "$6$", 기본 5000 rounds)를 구현합니다.
// salt 는 16자까지 쓰며 "rounds=" 접두는 지원하지 않습니다.
func sha512Crypt(password, salt string) string {
	salt, hash := sha512CryptRounds(password, salt, sha512CryptDefaultRounds)
	return "$6$" + salt + "$" + hash
}

const (
	sha512CryptDefaultRounds = 5000
	sha512CryptMinRounds     = 1000
	sha512CryptMaxRounds     = 999999999
	sha512CryptSaltLimit     = 16
)

// sha512CryptRounds 는 명세의 계산부입니다. 쓰인 salt(16자로 자름)와 86자 해시를
// 돌려줍니다. rounds 는 명세대로 [1000, 999999999] 로 맞춥니다. 운영 경로는 기본
// rounds 만 쓰고, 다른 값은 Drepper 공식 시험 벡터 검증용입니다.
func sha512CryptRounds(password, salt string, rounds int) (usedSalt, hash string) {
	if len(salt) > sha512CryptSaltLimit {
		salt = salt[:sha512CryptSaltLimit]
	}
	rounds = max(sha512CryptMinRounds, min(rounds, sha512CryptMaxRounds))
	initial, passwordSequence, saltSequence := cryptSequences([]byte(password), []byte(salt))
	// 반복마다 해시 객체를 새로 만들지 않고 Reset 으로 재사용하며, 결과도 같은
	// 버퍼에 다시 씁니다(Sum 은 Write 가 모두 끝난 뒤 호출되므로 digest 를 덮어써도 안전).
	var buf [sha512.Size]byte
	digest := append(buf[:0], initial...)
	h := sha512.New()
	for i := range rounds {
		h.Reset()
		if i&1 != 0 {
			h.Write(passwordSequence)
		} else {
			h.Write(digest)
		}
		if i%3 != 0 {
			h.Write(saltSequence)
		}
		if i%7 != 0 {
			h.Write(passwordSequence)
		}
		if i&1 != 0 {
			h.Write(digest)
		} else {
			h.Write(passwordSequence)
		}
		digest = h.Sum(digest[:0])
	}
	return salt, encodeCryptDigest(digest)
}

// SHA-crypt 명세의 초기 해시와 매 라운드에 다시 쓰는 비밀번호·소금 바이트열을 계산합니다.
func cryptSequences(password, salt []byte) ([]byte, []byte, []byte) {
	alternate := sha512.New()
	alternate.Write(password)
	alternate.Write(salt)
	alternate.Write(password)
	alternateSum := alternate.Sum(nil)

	initial := sha512.New()
	initial.Write(password)
	initial.Write(salt)
	for n := len(password); n > 0; n -= sha512.Size {
		initial.Write(alternateSum[:min(n, sha512.Size)])
	}
	for n := len(password); n > 0; n >>= 1 {
		if n&1 != 0 {
			initial.Write(alternateSum)
		} else {
			initial.Write(password)
		}
	}
	initialSum := initial.Sum(nil)

	passwordHash := sha512.New()
	for range len(password) {
		passwordHash.Write(password)
	}
	passwordSum := passwordHash.Sum(nil)
	passwordSequence := make([]byte, 0, len(password))
	for n := len(password); n > 0; n -= sha512.Size {
		passwordSequence = append(passwordSequence, passwordSum[:min(n, sha512.Size)]...)
	}

	saltHash := sha512.New()
	for range 16 + int(initialSum[0]) {
		saltHash.Write(salt)
	}
	saltSequence := saltHash.Sum(nil)[:len(salt)]
	return initialSum, passwordSequence, saltSequence
}

// glibc가 정한 바이트 순서와 crypt 전용 알파벳으로 최종 해시를 인코딩합니다.
func encodeCryptDigest(digest []byte) string {
	var out strings.Builder
	encode := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for range n {
			out.WriteByte(cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	for i := range 21 {
		// glibc 의 바이트 순서: (0,21,42), (22,43,1), (44,2,23), ...
		x, y, z := i, (i+21)%63, (i+42)%63
		switch i % 3 {
		case 1:
			x, y, z = (i+21)%63, (i+42)%63, i
		case 2:
			x, y, z = (i+42)%63, i, (i+21)%63
		}
		encode(digest[x], digest[y], digest[z], 4)
	}
	encode(0, 0, digest[63], 2)
	return out.String()
}
