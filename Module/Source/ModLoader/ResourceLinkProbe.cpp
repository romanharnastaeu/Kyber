// TEST ONLY: watches how resources are unregistered. Changes nothing in the game.
#include <Base/Log.h>
#include <Hook/HookManager.h>
#include <Windows.h>
#include <atomic>
#include <vector>

namespace Kyber
{
namespace
{
using u64 = unsigned long long;
std::atomic<u64> s_calls{ 0 };

bool Read(u64 at, void* out, size_t size)
{
    SIZE_T got = 0;
    return at > 0x10000 && at < 0x7FFFFFFF0000ull && ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<void*>(at), out, size, &got) && got == size;
}

u64 Q(u64 at)
{
    u64 v = 0;
    Read(at, &v, 8);
    return v;
}

// Where does the registry keep this resource? Looks one and two pointers deep.
void FindList(u64 registry, u64 resource)
{
    int found = 0;
    for (u64 o = 0; o < 0x400 && found < 12; o += 8)
    {
        const u64 p = Q(registry + o);
        if (p == resource)
            {
                KYBER_LOG(Info, "[Probe] direct: registry+0x" << std::hex << o);
                ++found;
            }
        u64 block[512];
        for (u64 part = 0; part < 64 && found < 12; ++part)
        {
            if (!Read(p + part * sizeof(block), block, sizeof(block)))
                break;
            for (u64 i = 0; i < 512; ++i)
            {
                if (block[i] == resource)
                {
                    KYBER_LOG(Info, "[Probe] one deep: [registry+0x" << std::hex << o << "]+0x" << part * sizeof(block) + i * 8 << " neighbours " << (i ? block[i - 1] : 0) << " " << (i < 511 ? block[i + 1] : 0));
                    ++found;
                }
                u64 node[8];
                if (part < 8 && (block[i] & 7) == 0 && block[i] != resource && Read(block[i], node, sizeof(node)))
                    for (int k = 0; k < 8; ++k)
                        if (node[k] == resource && found < 12)
                            {
                                KYBER_LOG(Info, "[Probe] two deep: [[registry+0x" << std::hex << o << "]+0x" << part * sizeof(block) + i * 8 << "]+0x" << k * 8);
                                ++found;
                            }
            }
        }
    }
    if (!found)
        KYBER_LOG(Info, "[Probe] resource not found in the registry");
}
} // namespace

u64 ResourceUnregisterProbeHk(u64 registry, u64 resource, u64 a3, u64 a4)
{
    static auto trampoline = HookManager::Call(ResourceUnregisterProbeHk);
    const u64 n = ++s_calls;
    if (n <= 3 || n == 100 || n == 2000)
    {
        KYBER_LOG(Info, "[Probe] call " << n << " registry 0x" << std::hex << registry << " resource 0x" << resource << " vtable 0x" << Q(resource));
        for (u64 o = 0; o < 0x100; o += 0x20)
            KYBER_LOG(Info, "[Probe]   registry+0x" << std::hex << o << ": " << Q(registry + o) << " " << Q(registry + o + 8) << " " << Q(registry + o + 16) << " " << Q(registry + o + 24));
        for (u64 o = 0; o < 0xA0; o += 0x20)
            KYBER_LOG(Info, "[Probe]   resource+0x" << std::hex << o << ": " << Q(resource + o) << " " << Q(resource + o + 8) << " " << Q(resource + o + 16) << " " << Q(resource + o + 24));
        FindList(registry, resource);
    }
    return trampoline(registry, resource, a3, a4);
}
} // namespace Kyber
