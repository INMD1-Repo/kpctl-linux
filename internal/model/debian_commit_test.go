package model

import "testing"

func TestDebianSourceTags(t *testing.T) {
	for _, v := range []string{"6.1.177-1", "6.1.177-2", "6.1.177-1~deb12u1", "6.1.177-1+deb12u1"} {
		pkg, stable, ok := DebianSourceTags("12", v)
		back, valid := NativeTagVersion("debian", "12", pkg)
		if !ok || stable != "v6.1.177" || !valid || back != v {
			t.Fatal(pkg, stable, v)
		}
	}
	for _, v := range []string{"6.1.177", "6.12.177-1", "6.1.177-1^", "6.1.177-1_deb12u1"} {
		if _, _, ok := DebianSourceTags("12", v); ok {
			t.Fatal(v)
		}
	}
}
