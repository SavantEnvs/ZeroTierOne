// Network config loading and the local frame path. Input: [u16 BE len][network config dictionary]
// then [u16 BE len][frame]... The dictionary is what ZT_STATE_OBJECT_NETWORK_CONFIG returns when
// ZT_Node_join(ZT_FUZZ_NWID) loads the cached config (Network ctor -> Dictionary ->
// NetworkConfig::fromDictionary: routes, static IPs, rules, capabilities, tags, COM/COO, DNS, SSO).
// Each frame record is [6 dst MAC][6 src MAC][2 ethertype][2 vlan][payload], sent with
// ZT_Node_processVirtualNetworkFrame (Switch::onLocalEthernet, ARP/NDP emulation, multicast,
// and the rules engine in Network::filterOutgoingPacket).
#include "zt_common.hpp"

static uint64_t mac48(const uint8_t* p)
{
	uint64_t m = 0;
	for (int i = 0; i < 6; ++i)
		m = (m << 8) | p[i];
	return m;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	std::vector<std::pair<const uint8_t*, size_t> > recs = ztFuzzSplit(data, size);
	if (recs.empty())
		return -1;
	ZtFuzzNode z;
	z.put(ZT_STATE_OBJECT_NETWORK_CONFIG, ZT_FUZZ_NWID, std::string((const char*)recs[0].first, recs[0].second));
	z.put(ZT_STATE_OBJECT_PEER, ZT_FUZZ_PEER_ADDR, ztFuzzPeerRecord());
	if (! z.start())
		return 0;
	ZT_Node_join(z.node, ZT_FUZZ_NWID, nullptr, nullptr);
	ZT_VirtualNetworkConfig* nc = ZT_Node_networkConfig(z.node, ZT_FUZZ_NWID);
	if (nc)
		ZT_Node_freeQueryResult(z.node, nc);
	for (size_t i = 1; i < recs.size(); ++i) {
		const uint8_t* f = recs[i].first;
		size_t n = recs[i].second;
		if (n < 16)
			continue;
		z.now += 100;
		ZT_Node_processVirtualNetworkFrame(
			z.node, nullptr, z.now, ZT_FUZZ_NWID, mac48(f + 6), mac48(f), ((unsigned int)f[12] << 8) | f[13], ((unsigned int)f[14] << 8) | f[15], f + 16, (unsigned int)(n - 16), &z.deadline);
	}
	z.background();
	ZT_Node_leave(z.node, ZT_FUZZ_NWID, nullptr, nullptr);
	return 0;
}
