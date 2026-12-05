package main

import "testing"

func TestCheckDropped(t *testing.T) {
	ok := "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t00000000000004fb\nCapEff:\t00000000000004fb\nCapBnd:\t00000000000004fb\nCapAmb:\t0000000000000000\n"
	if err := checkDropped(ok); err != nil {
		t.Errorf("kept caps refused: %v", err)
	}
	if keptMask() != 0x4fb {
		t.Errorf("kept mask %#x", keptMask())
	}
	netAdmin := "CapInh:\t0000000000000000\nCapPrm:\t00000000000014fb\nCapEff:\t00000000000004fb\nCapBnd:\t00000000000004fb\nCapAmb:\t0\n"
	if checkDropped(netAdmin) == nil {
		t.Error("NET_ADMIN left in the permitted set accepted")
	}
	bnd := "CapInh:\t0\nCapPrm:\t4fb\nCapEff:\t4fb\nCapBnd:\t000001ffffffffff\nCapAmb:\t0\n"
	if checkDropped(bnd) == nil {
		t.Error("a full bounding set accepted")
	}
	if checkDropped("CapInh:\t0\n") == nil {
		t.Error("missing fields accepted")
	}
}
