// Planet and moon world definitions loaded through the state store. Input: [u16 BE len][planet]
// [rest = moon]. The planet is what ZT_STATE_OBJECT_PLANET returns while ZT_Node_new builds the
// Topology (World::deserialize, then shouldBeReplacedBy against the built-in planet); the moon is
// what ZT_STATE_OBJECT_MOON returns for ZT_Node_orbit (Topology::addMoon -> World::deserialize ->
// addWorld). The moon's world id argument is taken from the moon bytes (offset 1, big-endian),
// which is where the serialized format keeps it.
#include "zt_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size < 2)
		return -1;
	size_t pl = ((size_t)data[0] << 8) | data[1];
	if (pl > size - 2)
		pl = size - 2;
	const uint8_t* planet = data + 2;
	const uint8_t* moon = planet + pl;
	size_t ml = size - 2 - pl;
	ZtFuzzNode z;
	if (pl)
		z.put(ZT_STATE_OBJECT_PLANET, 0, std::string((const char*)planet, pl));
	if (ml)
		z.anyId[ZT_STATE_OBJECT_MOON] = std::string((const char*)moon, ml);
	if (! z.start())
		return 0;
	if (ml >= 9) {
		uint64_t id = 0;
		for (int i = 1; i < 9; ++i)
			id = (id << 8) | moon[i];
		ZT_Node_orbit(z.node, nullptr, id, 0);
	}
	z.background();
	ZT_PeerList* l = ZT_Node_peers(z.node);
	if (l)
		ZT_Node_freeQueryResult(z.node, l);
	return 0;
}
