package netset

import (
	"net/netip"
	"reflect"
	"testing"
)

// mustSet dựng PrefixSet từ chuỗi, dừng test nếu sai.
func mustSet(t *testing.T, s ...string) PrefixSet {
	t.Helper()
	p, err := FromStrings(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSubtract_26From24(t *testing.T) {
	got := mustSet(t, "10.254.130.0/24").Subtract(mustSet(t, "10.254.130.0/26")).Strings()
	want := []string{"10.254.130.64/26", "10.254.130.128/25"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestIntersect_Disjoint(t *testing.T) {
	if !mustSet(t, "10.0.0.0/8").Intersect(mustSet(t, "11.0.0.0/8")).Empty() {
		t.Fatal("phải rỗng")
	}
	got := mustSet(t, "10.0.0.0/8").Intersect(mustSet(t, "10.1.0.0/16")).Strings()
	if !reflect.DeepEqual(got, []string{"10.1.0.0/16"}) {
		t.Fatalf("got %v", got)
	}
}

func TestAll_IPv6(t *testing.T) {
	if got := All("ip6").Strings(); !reflect.DeepEqual(got, []string{"::/0"}) {
		t.Fatalf("got %v", got)
	}
	if got := All("ip").Strings(); !reflect.DeepEqual(got, []string{"0.0.0.0/0"}) {
		t.Fatalf("got %v", got)
	}
}

func TestNilIsAll(t *testing.T) {
	s, _ := FromStrings(nil)
	if !s.IsAny() || s.Empty() || s.Strings() != nil {
		t.Fatal("nil phải là tất cả")
	}
	e, _ := FromStrings([]string{})
	if !e.Empty() {
		t.Fatal("[] phải là rỗng")
	}
}

func TestMergeSiblings(t *testing.T) {
	got := mustSet(t, "10.0.0.0/25", "10.0.0.128/25").Strings()
	if !reflect.DeepEqual(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("got %v", got)
	}
}

func TestPortSubtract(t *testing.T) {
	got := NewPortSet([][2]int{{1, 1024}}).Subtract(NewPortSet([][2]int{{22, 22}})).Ranges()
	if !reflect.DeepEqual(got, [][2]int{{1, 21}, {23, 1024}}) {
		t.Fatalf("got %v", got)
	}
	if !NewPortSet(nil).Intersect(NewPortSet([][2]int{{80, 80}})).Contains(80) {
		t.Fatal("nil là tất cả port")
	}
}

func TestIsNonPublic(t *testing.T) {
	yes := []string{"10.1.0.0/16", "172.16.5.0/24", "192.168.1.1/32", "127.0.0.1/32", "169.254.0.0/16", "::1/128", "fe80::/10", "fd00::/8"}
	no := []string{"100.64.0.0/10", "198.18.0.0/15", "224.0.0.0/4", "8.8.8.8/32", "2001:db8::/32", "172.32.0.0/16", "10.0.0.0/7"}
	for _, s := range yes {
		if !IsNonPublic(netip.MustParsePrefix(s)) {
			t.Errorf("%s phải không-public", s)
		}
	}
	for _, s := range no {
		if IsNonPublic(netip.MustParsePrefix(s)) {
			t.Errorf("%s phải public", s)
		}
	}
}

func TestPublicPart_Mixed(t *testing.T) {
	got := PublicPart(mustSet(t, "10.0.0.0/7")).Strings()
	if !reflect.DeepEqual(got, []string{"11.0.0.0/8"}) {
		t.Fatalf("got %v", got)
	}
}

func TestContains(t *testing.T) {
	s := mustSet(t, "10.0.0.0/8")
	if !s.Contains(netip.MustParseAddr("10.2.3.4")) || s.Contains(netip.MustParseAddr("11.0.0.1")) {
		t.Fatal("Contains sai")
	}
}

func TestOverlaps(t *testing.T) {
	a, _ := FromStrings([]string{"10.0.0.0/24"})
	b, _ := FromStrings([]string{"10.0.0.128/25"})
	c, _ := FromStrings([]string{"10.0.1.0/24"})
	if !a.Overlaps(b) || a.Overlaps(c) || !AnySet().Overlaps(a) {
		t.Fatal("PrefixSet.Overlaps sai")
	}
	if !NewPortSet([][2]int{{1, 10}}).Overlaps(NewPortSet([][2]int{{10, 20}})) ||
		NewPortSet([][2]int{{1, 9}}).Overlaps(NewPortSet([][2]int{{10, 20}})) {
		t.Fatal("PortSet.Overlaps sai")
	}
}
