// Node identity loading. The input is the text ZT_STATE_OBJECT_IDENTITY_SECRET returns while
// ZT_Node_new starts the node (Identity::fromString, locallyValidate, toString round trip); bytes
// after the first NUL are what ZT_STATE_OBJECT_IDENTITY_PUBLIC returns for the comparison that
// follows. An empty input is rejected: the stateGet contract treats a length <= 0 as "no object",
// on which the node generates a fresh identity instead of parsing one.
#include "zt_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
	if (size == 0)
		return -1;
	const uint8_t* nul = (const uint8_t*)memchr(data, 0, size);
	size_t sl = nul ? (size_t)(nul - data) : size;
	if (sl == 0)
		return -1;
	ZtFuzzNode z;
	z.put(ZT_STATE_OBJECT_IDENTITY_SECRET, 0, std::string((const char*)data, sl));
	if (nul)
		z.put(ZT_STATE_OBJECT_IDENTITY_PUBLIC, 0, std::string((const char*)nul + 1, size - sl - 1));
	if (! z.start())
		return 0;
	ZT_NodeStatus st;
	ZT_Node_status(z.node, &st);
	return 0;
}
