// 이 파일: MOK 비밀번호 해시를 SHA-crypt 시험 벡터와 OpenSSL 결과에 대조합니다.
package controller

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestSHA512CryptVectors(t *testing.T) {
	// glibc crypt(3) / Drepper 명세의 시험 벡터.
	cases := []struct{ password, salt, want string }{
		{"Hello world!", "saltstring", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		// 16자 초과 salt 는 16자로 잘립니다 (명세 벡터의 rounds=5000 은 기본값과 같은 계산).
		{"This is just a test", "toolongsaltstring", "$6$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
	}
	for _, c := range cases {
		if got := sha512Crypt(c.password, c.salt); got != c.want {
			t.Fatalf("sha512Crypt(%q,%q)=%s want %s", c.password, c.salt, got, c.want)
		}
	}
}

// Drepper SHA-crypt 명세(sha-crypt.txt)의 SHA-512 공식 벡터 전체. rounds= 를 쓰는
// 벡터는 계산부(sha512CryptRounds)로 검증합니다: 64바이트를 넘는 긴 비밀번호,
// 16자 초과 salt 절단, 짧은 salt, 정확히 16자 salt, 최소 rounds(1000) 보정.
func TestSHA512CryptDrepperVectors(t *testing.T) {
	cases := []struct {
		setting, password, want string
	}{
		{"$6$saltstring", "Hello world!",
			"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"},
		{"$6$rounds=10000$saltstringsaltstring", "Hello world!",
			"$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."},
		{"$6$rounds=5000$toolongsaltstring", "This is just a test",
			"$6$rounds=5000$toolongsaltstrin$lQ8jolhgVRVhY4b5pZKaysCLi0QBxGoNeKQzQ3glMhwllF7oGDZxUhx1yxdYcz/e1JSbq3y6JMxxl8audkUEm0"},
		{"$6$rounds=1400$anotherlongsaltstring", "a very much longer text to encrypt.  This one even stretches over morethan one line.",
			"$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1"},
		{"$6$rounds=77777$short", "we have a short salt string but not a short password",
			"$6$rounds=77777$short$WuQyW2YR.hBNpjjRhpYD/ifIw05xdfeEyQoMxIXbkvr0gge1a1x3yRULJ5CCaUeOxFmtlcGZelFl5CxtgfiAc0"},
		{"$6$rounds=123456$asaltof16chars..", "a short string",
			"$6$rounds=123456$asaltof16chars..$BtCwjqMJGx5hrJhZywWvt0RLE8uZ4oPwcelCjmw2kSYu.Ec6ycULevoBK25fs2xXgMNrCzIMVcgEJAstJeonj1"},
		{"$6$rounds=10$roundstoolow", "the minimum number is still observed",
			"$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX."},
	}
	for _, c := range cases {
		salt := strings.TrimPrefix(c.setting, "$6$")
		rounds, prefix := sha512CryptDefaultRounds, ""
		if r, ok := strings.CutPrefix(salt, "rounds="); ok {
			n, rest, _ := strings.Cut(r, "$")
			v, err := strconv.Atoi(n)
			if err != nil {
				t.Fatal(err)
			}
			rounds, salt = v, rest
			prefix = "rounds=" + strconv.Itoa(max(1000, v)) + "$"
		}
		used, hash := sha512CryptRounds(c.password, salt, rounds)
		if got := "$6$" + prefix + used + "$" + hash; got != c.want {
			t.Errorf("%s %q:\n got  %s\n want %s", c.setting, c.password, got, c.want)
		}
	}
}

func TestSHA512CryptMatchesOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl 없음")
	}
	for _, pw := range []string{"ABCDE", "a much longer password that exceeds sixty-four bytes in length for sure!!"} {
		out, err := exec.Command("openssl", "passwd", "-6", "-salt", "Zx9./abcdEFGH123", pw).Output()
		if err != nil {
			t.Skipf("openssl passwd -6 미지원: %v", err)
		}
		if want := strings.TrimSpace(string(out)); sha512Crypt(pw, "Zx9./abcdEFGH123") != want {
			t.Fatalf("openssl 과 불일치: %s", want)
		}
	}
	hash, err := mokPasswordHash("ABCDE")
	if err != nil || !strings.HasPrefix(hash, "$6$") || len(hash) != 3+16+1+86 {
		t.Fatalf("mokPasswordHash 형식: %q %v", hash, err)
	}
}
