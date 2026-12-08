package netset

import "net/netip"

// nonPublic là tập địa chỉ không-public cố định (D-133); đổi tập này = sửa code và nâng engine_version.
var nonPublic = mustPrefixes(
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
	"::1/128", "fe80::/10", "fc00::/7",
)

// mustPrefixes parse danh sách prefix hằng, panic nếu sai.
func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsNonPublic cho biết p nằm trọn trong tập không-public cố định.
func IsNonPublic(p netip.Prefix) bool {
	p = p.Masked()
	for _, n := range nonPublic {
		if n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// IsNonPublicAddr cho biết một địa chỉ thuộc tập không-public.
func IsNonPublicAddr(a netip.Addr) bool {
	return IsNonPublic(netip.PrefixFrom(a, a.BitLen()))
}

// PublicPart trả phần của s nằm ngoài tập không-public (D-041, D-133).
func PublicPart(s PrefixSet) PrefixSet {
	return s.Subtract(PrefixSet{p: normalize(append([]netip.Prefix(nil), nonPublic...))})
}
