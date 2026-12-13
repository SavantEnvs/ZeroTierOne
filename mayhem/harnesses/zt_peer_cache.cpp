// Peer cache records loaded through the state store. The input is what ZT_STATE_OBJECT_PEER returns
// for PEER (Topology::getPeer -> Peer::deserializeFromCache: identity, key agreement, versions,
// cached paths and attemptToContactAt). The load is triggered by trusted-path ECHO packets from
// PEER (the first one loads the record, the second is handled with the loaded peer), then the
// peer list is exported with ZT_Node_peers.
#include "zt_common.hpp"

static std::string echoFromPeer()
{
	std::string p;
	for (int i = 0; i < 8; ++i)
		p.push_back((char)(0x11 * (i + 1)));   // packet id
	for (int s = 32; s >= 0; s -= 8)
		p.push_back((char)((ZT_FUZZ_NODE_ADDR >> s) & 0xff));
	for (int s = 32; s >= 0; s -= 8)
		p.push_back((char)((ZT_FUZZ_PEER_ADDR >> s) & 0xff));
	p.push_back((char)(2 << 3));   // flags: cipher NO_CRYPTO_TRUSTED_PATH, 0 hops
	for (int s = 56; s >= 0; s -= 8)
		p.push_back((char)((ZT_FUZZ_TRUSTED_PATH_ID >> s) & 0xff));
	p.push_back((char)0x08);   // VERB_ECHO
	p += "ping";
	return p;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	ZtFuzzNode z;
	z.put(ZT_STATE_OBJECT_PEER, ZT_FUZZ_PEER_ADDR, std::string((const char*)data, size));
	if (! z.start())
		return 0;
	z.trustPath();
	const std::string echo = echoFromPeer();
	z.wire((const uint8_t*)echo.data(), echo.size());
	z.wire((const uint8_t*)echo.data(), echo.size());
	z.background();
	ZT_PeerList* l = ZT_Node_peers(z.node);
	if (l)
		ZT_Node_freeQueryResult(z.node, l);
	return 0;
}
