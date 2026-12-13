// ZT_Node_processWirePacket over an authenticated (trusted-path) link from a known peer.
// Input: [u16 BE len][packet]... each packet is delivered from 10.0.0.1:9993, which is configured as
// a trusted physical path (ZT_Node_setPhysicalPathConfiguration). Packets that name PEER as source,
// use cipher suite 2 (NO_CRYPTO_TRUSTED_PATH) and carry ZT_FUZZ_TRUSTED_PATH_ID in the MAC field
// pass authentication, so every verb handler (IncomingPacket::_do*), fragment reassembly in Switch,
// LZ4 decompression and the credential/COM deserializers are reachable. The node has joined
// ZT_FUZZ_NWID, whose controller is PEER, so NETWORK_CONFIG / credentials / frames are accepted.
#include "zt_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	ZtFuzzNode z;
	z.put(ZT_STATE_OBJECT_PEER, ZT_FUZZ_PEER_ADDR, ztFuzzPeerRecord());
	if (! z.start())
		return 0;
	z.trustPath();
	ZT_Node_join(z.node, ZT_FUZZ_NWID, nullptr, nullptr);
	for (auto& p : ztFuzzSplit(data, size))
		z.wire(p.first, p.second);
	z.background();
	ZT_PeerList* pl = ZT_Node_peers(z.node);
	if (pl)
		ZT_Node_freeQueryResult(z.node, pl);
	ZT_VirtualNetworkConfig* nc = ZT_Node_networkConfig(z.node, ZT_FUZZ_NWID);
	if (nc)
		ZT_Node_freeQueryResult(z.node, nc);
	return 0;
}
