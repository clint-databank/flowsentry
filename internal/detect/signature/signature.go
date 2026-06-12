package signature

type Vector string

const (
	VectorUDPAmplificationDNS       Vector = "udp_amp_dns"
	VectorUDPAmplificationNTP       Vector = "udp_amp_ntp"
	VectorUDPAmplificationSNMP      Vector = "udp_amp_snmp"
	VectorUDPAmplificationLDAP      Vector = "udp_amp_ldap"
	VectorUDPAmplificationSSDP      Vector = "udp_amp_ssdp"
	VectorUDPAmplificationMemcached Vector = "udp_amp_memcached"
	VectorUDPAmplificationChargen   Vector = "udp_amp_chargen"
	VectorUDPAmplificationQOTD      Vector = "udp_amp_qotd"
	VectorUDPAmplificationUnknown   Vector = "udp_amp_unknown"
	VectorSYNFlood                  Vector = "syn_flood"
	VectorICMPFlood                 Vector = "icmp_flood"
	VectorUDPFlood                  Vector = "udp_flood"
	VectorCarpetBomb                Vector = "carpet_bomb"
	VectorVolumetric                Vector = "volumetric"
	VectorAnomaly                   Vector = "anomaly"
)

type Snapshot struct {
	PPS               uint64
	UDPPS             uint64
	ICMPPS            uint64
	SYNCount          uint64
	ACKCount          uint64
	DominantSrcPort   uint16
	DominantPortPPS   uint64
	ThresholdBreached bool
	CarpetBomb        bool
	MinAttackPPS      uint64
	SYNRatio          float64
}

func Classify(s Snapshot) (Vector, bool) {
	if s.PPS < s.MinAttackPPS {
		return "", false
	}
	if s.CarpetBomb {
		return VectorCarpetBomb, true
	}
	if ratioAtLeast(s.UDPPS, s.PPS, 0.8) {
		if vector, ok := amplificationVector(s.DominantSrcPort); ok && ratioAtLeast(s.DominantPortPPS, s.PPS, 0.8) {
			return vector, true
		}
		if s.ThresholdBreached {
			return VectorUDPFlood, true
		}
	}
	if float64(s.SYNCount)/float64(s.ACKCount+1) > synRatio(s.SYNRatio) {
		return VectorSYNFlood, true
	}
	if ratioAtLeast(s.ICMPPS, s.PPS, 0.9) {
		return VectorICMPFlood, true
	}
	if s.ThresholdBreached {
		return VectorVolumetric, true
	}
	return "", false
}

func amplificationVector(port uint16) (Vector, bool) {
	switch port {
	case 53:
		return VectorUDPAmplificationDNS, true
	case 123:
		return VectorUDPAmplificationNTP, true
	case 161:
		return VectorUDPAmplificationSNMP, true
	case 389:
		return VectorUDPAmplificationLDAP, true
	case 1900:
		return VectorUDPAmplificationSSDP, true
	case 11211:
		return VectorUDPAmplificationMemcached, true
	case 19:
		return VectorUDPAmplificationChargen, true
	case 17:
		return VectorUDPAmplificationQOTD, true
	case 0:
		return VectorUDPAmplificationUnknown, true
	default:
		return "", false
	}
}

func ratioAtLeast(value, total uint64, want float64) bool {
	return total > 0 && float64(value)/float64(total) >= want
}

func synRatio(value float64) float64 {
	if value <= 0 {
		return 5.0
	}
	return value
}
