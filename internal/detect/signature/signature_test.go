package signature

import "testing"

func TestClassifyNTPAmplification(t *testing.T) {
	vector, ok := Classify(Snapshot{PPS: 10000, UDPPS: 9000, DominantSrcPort: 123, DominantPortPPS: 8500, MinAttackPPS: 5000})
	if !ok || vector != VectorUDPAmplificationNTP {
		t.Fatalf("expected ntp amplification, got %q ok=%v", vector, ok)
	}
}

func TestClassifyBelowFloor(t *testing.T) {
	_, ok := Classify(Snapshot{PPS: 4999, UDPPS: 4999, DominantSrcPort: 53, DominantPortPPS: 4999, MinAttackPPS: 5000})
	if ok {
		t.Fatalf("did not expect vector below floor")
	}
}
