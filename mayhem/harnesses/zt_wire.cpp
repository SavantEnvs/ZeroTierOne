// ZT_Node_processWirePacket on the unauthenticated surface a remote attacker has: no trusted path,
// no known peers. Input: [u16 BE len][datagram]... each delivered from 10.0.0.1:9993. Reaches
// Switch::onRemotePacket (fragment and relay handling, WHOIS queueing), Packet header parsing and
// the cleartext HELLO path (IncomingPacket::_doHELLO up to its MAC check).
#include "zt_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	ZtFuzzNode z;
	if (! z.start())
		return 0;
	for (auto& p : ztFuzzSplit(data, size))
		z.wire(p.first, p.second);
	z.background();
	return 0;
}
