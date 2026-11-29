// 이 파일: MOK 콘솔 비밀번호용 SHA-512 crypt($6$) — 외부 프로세스 없이 store 락 안에서도 빠르게 계산합니다.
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

const sha512CryptDefaultRounds = 5000

// sha512CryptRounds 는 명세의 계산부입니다. 쓰인 salt(16자로 자름)와 86자 해시를
// 돌려줍니다. rounds 는 명세대로 [1000, 999999999] 로 맞춥니다. 운영 경로는 기본
// rounds 만 쓰고, 다른 값은 Drepper 공식 시험 벡터 검증용입니다.
func sha512CryptRounds(password, salt string, rounds int) (usedSalt, hash string) {
	if len(salt) > 16 {
		salt = salt[:16]
	}
	rounds = max(1000, min(rounds, 999999999))
	p, s := []byte(password), []byte(salt)

	b := sha512.New()
	b.Write(p)
	b.Write(s)
	b.Write(p)
	sumB := b.Sum(nil)

	a := sha512.New()
	a.Write(p)
	a.Write(s)
	for n := len(p); n > 0; n -= 64 {
		a.Write(sumB[:min(n, 64)])
	}
	for n := len(p); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(p)
		}
	}
	sumA := a.Sum(nil)

	dp := sha512.New()
	for range len(p) {
		dp.Write(p)
	}
	sumDP := dp.Sum(nil)
	pSeq := make([]byte, 0, len(p))
	for n := len(p); n > 0; n -= 64 {
		pSeq = append(pSeq, sumDP[:min(n, 64)]...)
	}

	ds := sha512.New()
	for range 16 + int(sumA[0]) {
		ds.Write(s)
	}
	sSeq := ds.Sum(nil)[:len(s)]

	// 반복마다 해시 객체를 새로 만들지 않고 Reset 으로 재사용하며, 결과도 같은
	// 버퍼에 다시 씁니다(Sum 은 Write 가 모두 끝난 뒤 호출되므로 c 를 덮어써도 안전).
	var buf [sha512.Size]byte
	c := append(buf[:0], sumA...)
	h := sha512.New()
	for i := range rounds {
		h.Reset()
		if i&1 != 0 {
			h.Write(pSeq)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(sSeq)
		}
		if i%7 != 0 {
			h.Write(pSeq)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(pSeq)
		}
		c = h.Sum(c[:0])
	}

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
		encode(c[x], c[y], c[z], 4)
	}
	encode(0, 0, c[63], 2)
	return salt, out.String()
}
