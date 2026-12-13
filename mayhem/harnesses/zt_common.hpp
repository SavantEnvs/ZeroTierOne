// Shared scaffolding for the ZeroTier One libFuzzer harnesses. Everything goes through the public
// C API in include/ZeroTierOne.h: a fresh ZT_Node per input, with an in-memory state store behind
// the stateGet callback (the only way the core loads identities, worlds, peers and network configs)
// and no-op sinks for the outbound callbacks. No state is kept across inputs.
#ifndef ZT_FUZZ_COMMON_HPP
#define ZT_FUZZ_COMMON_HPP

#include "ZeroTierOne.h"

#include <arpa/inet.h>
#include <map>
#include <netinet/in.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <vector>

// Fixed identities so ZT_Node_new never falls into identity generation (a slow proof of work) and
// every run sees the same addresses. NODE is "us"; PEER is the remote node the trusted-path
// harnesses talk to (and the controller of ZT_FUZZ_NWID).
static const char ZT_FUZZ_NODE_SECRET[] =
	"79c47b5297:0:51c0ef2d120052fb29ee65af3db5e1fe2d733617e9716381851634ce31528b4aea6d637327fee9e98acb3020c9ace876fb9d5e5d6fd946fe9f5db4de9e246b56:"
	"9ec149d9651a111918da9981a6b928f97155d85b98b9d43052d8fc6b4048b1ca4788372613a88f28b27427fa6053c1298b7c3968514dc75498b7404218c60264";
static const uint64_t ZT_FUZZ_NODE_ADDR = 0x79c47b5297ULL;
static const char ZT_FUZZ_PEER_PUBLIC_HEX[] =
	"34216c25a81338739f52f6263bbd77dd93420db46e1c595795d86fd103388c1f33700f1b12d05784311507b39360903789e8106c644ea6e4e01700d18fd94372";
static const uint64_t ZT_FUZZ_PEER_ADDR = 0x902c6e47aeULL;
// A network whose controller is PEER (controller address = top 40 bits of the network id).
static const uint64_t ZT_FUZZ_NWID = 0x902c6e47ae000001ULL;
static const uint64_t ZT_FUZZ_TRUSTED_PATH_ID = 0x0102030405060708ULL;

struct ZtFuzzNode {
	std::map<std::pair<int, uint64_t>, std::string> state;	 // (object type, id[0]) -> bytes
	std::map<int, std::string> anyId;						 // object type -> bytes, whatever the id
	ZT_Node* node = nullptr;
	int64_t now = 1700000000000LL;
	volatile int64_t deadline = 0;

	ZtFuzzNode()
	{
		put(ZT_STATE_OBJECT_IDENTITY_SECRET, 0, std::string(ZT_FUZZ_NODE_SECRET));
	}
	~ZtFuzzNode()
	{
		if (node)
			ZT_Node_delete(node);
	}

	void put(int type, uint64_t id, const std::string& v)
	{
		state[std::make_pair(type, id)] = v;
	}

	static int stateGet(ZT_Node*, void* uptr, void*, enum ZT_StateObjectType t, const uint64_t id[2], void* buf, unsigned int len)
	{
		ZtFuzzNode* self = (ZtFuzzNode*)uptr;
		const std::string* v = nullptr;
		auto it = self->state.find(std::make_pair((int)t, (t == ZT_STATE_OBJECT_IDENTITY_SECRET || t == ZT_STATE_OBJECT_IDENTITY_PUBLIC || t == ZT_STATE_OBJECT_PLANET) ? (uint64_t)0 : id[0]));
		if (it != self->state.end())
			v = &it->second;
		else {
			auto a = self->anyId.find((int)t);
			if (a != self->anyId.end())
				v = &a->second;
		}
		if (! v)
			return -1;
		unsigned int n = (unsigned int)v->size();
		if (n > len)
			n = len;
		memcpy(buf, v->data(), n);
		return (int)n;
	}
	static void statePut(ZT_Node*, void*, void*, enum ZT_StateObjectType, const uint64_t[2], const void*, int)
	{
	}
	static int wireSend(ZT_Node*, void*, void*, int64_t, const struct sockaddr_storage*, const void*, unsigned int, unsigned int)
	{
		return 0;
	}
	static void frame(ZT_Node*, void*, void*, uint64_t, void**, uint64_t, uint64_t, unsigned int, unsigned int, const void*, unsigned int)
	{
	}
	static int netconf(ZT_Node*, void*, void*, uint64_t, void**, enum ZT_VirtualNetworkConfigOperation, const ZT_VirtualNetworkConfig*)
	{
		return 0;
	}
	static void event(ZT_Node*, void*, void*, enum ZT_Event, const void*)
	{
	}

	bool start()
	{
		ZT_Node_Callbacks cb;
		memset(&cb, 0, sizeof(cb));
		cb.version = 0;
		cb.statePutFunction = statePut;
		cb.stateGetFunction = stateGet;
		cb.wirePacketSendFunction = wireSend;
		cb.virtualNetworkFrameFunction = frame;
		cb.virtualNetworkConfigFunction = netconf;
		cb.eventCallback = event;
		ZT_Node_Config cfg;
		memset(&cfg, 0, sizeof(cfg));
		if (ZT_Node_new(&node, &cfg, this, nullptr, &cb, now) != ZT_RESULT_OK) {
			node = nullptr;
			return false;
		}
		return true;
	}

	// Trust 10.0.0.0/8 with ZT_FUZZ_TRUSTED_PATH_ID: packets from there with cipher suite
	// NO_CRYPTO_TRUSTED_PATH carrying that id in the MAC field skip authentication.
	void trustPath()
	{
		struct sockaddr_storage net;
		memset(&net, 0, sizeof(net));
		struct sockaddr_in* in = (struct sockaddr_in*)&net;
		in->sin_family = AF_INET;
		in->sin_addr.s_addr = htonl(0x0a000000);
		in->sin_port = htons(8);   // netmask bits
		ZT_PhysicalPathConfiguration pc;
		memset(&pc, 0, sizeof(pc));
		pc.trustedPathId = ZT_FUZZ_TRUSTED_PATH_ID;
		ZT_Node_setPhysicalPathConfiguration(node, &net, &pc);
	}

	void wire(const uint8_t* p, size_t n)
	{
		struct sockaddr_storage from;
		memset(&from, 0, sizeof(from));
		struct sockaddr_in* in = (struct sockaddr_in*)&from;
		in->sin_family = AF_INET;
		in->sin_addr.s_addr = htonl(0x0a000001);
		in->sin_port = htons(9993);
		now += 250;
		ZT_Node_processWirePacket(node, nullptr, now, 1, &from, p, (unsigned int)n, &deadline);
	}

	void background()
	{
		now += 1000;
		ZT_Node_processBackgroundTasks(node, nullptr, now, &deadline);
	}
};

// The serialized peer-cache record (Peer::serializeForCache layout: version 2, identity, protocol
// and software versions, zero cached paths) that ZT_STATE_OBJECT_PEER returns for PEER.
static inline std::string ztFuzzPeerRecord()
{
	std::string r;
	r.push_back((char)2);
	for (int s = 32; s >= 0; s -= 8)
		r.push_back((char)((ZT_FUZZ_PEER_ADDR >> s) & 0xff));
	r.push_back((char)0);	// identity type C25519
	for (size_t i = 0; i + 1 < sizeof(ZT_FUZZ_PEER_PUBLIC_HEX); i += 2) {
		char h[3] = { ZT_FUZZ_PEER_PUBLIC_HEX[i], ZT_FUZZ_PEER_PUBLIC_HEX[i + 1], 0 };
		r.push_back((char)strtoul(h, nullptr, 16));
	}
	r.push_back((char)0);	// no private key
	const uint16_t v[5] = { 12, 1, 14, 2, 0 };	 // proto, major, minor, revision, path count
	for (int i = 0; i < 5; ++i) {
		r.push_back((char)(v[i] >> 8));
		r.push_back((char)(v[i] & 0xff));
	}
	return r;
}

// Split fuzz bytes into records: [u16 big-endian length][bytes]... (a short tail is one record).
static inline std::vector<std::pair<const uint8_t*, size_t> > ztFuzzSplit(const uint8_t* d, size_t n)
{
	std::vector<std::pair<const uint8_t*, size_t> > out;
	while (n >= 2) {
		size_t l = ((size_t)d[0] << 8) | d[1];
		d += 2;
		n -= 2;
		if (l > n)
			l = n;
		out.push_back(std::make_pair(d, l));
		d += l;
		n -= l;
	}
	return out;
}

#endif
