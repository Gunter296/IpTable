package reach

import "testing"

func TestSideCovers_InIfOneWay(t *testing.T) {
	withIf := tr("drop", tInIf("eth0"))
	plain := tr("accept")
	if SideCovers(withIf, plain) {
		t.Fatal("coverer có -i, covered không có -i phải false")
	}
	if !SideCovers(plain, withIf) {
		t.Fatal("coverer không điều kiện phải che")
	}
}

func TestSideCovers_Unmodeled(t *testing.T) {
	c := tr("drop")
	c.Match.UnmodeledMatches = []string{"-m foo"}
	if SideCovers(c, tr("accept")) {
		t.Fatal("unmodeled_matches phải không che")
	}
}

func TestSideCovers_StateSuperset(t *testing.T) {
	c, d := tr("drop"), tr("accept")
	c.Match.State = []string{"NEW", "ESTABLISHED"}
	d.Match.State = []string{"NEW"}
	if !SideCovers(c, d) {
		t.Fatal("state superset phải che")
	}
	if SideCovers(d, c) {
		t.Fatal("state subset không được che")
	}
}

func TestSideCovers_AnyPortNever(t *testing.T) {
	c := tr("drop")
	c.Match.AnyPort = [][2]int{{80, 80}}
	if SideCovers(c, tr("accept")) || SideCovers(tr("drop"), c) {
		t.Fatal("any_port không che")
	}
}
